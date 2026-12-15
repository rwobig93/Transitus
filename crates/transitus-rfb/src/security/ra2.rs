//! RealVNC RSA-AES security types: RA2 (5), RA2ne (6), RA2_256 (129), RA2ne_256 (130).
//!
//! UNVERIFIED AGAINST AN AUTHORITATIVE SPECIFICATION. RealVNC publishes no wire spec. This
//! module follows the community rfbproto document ("RSA-AES Security Type" and following
//! sections of github.com/rfbproto/rfbproto `rfbproto.rst`) and the
//! interoperable TigerVNC client (`common/rfb/CSecurityRSAAES.cxx`,
//! `common/rdr/AES{In,Out}Stream.cxx`, master). Neither is RealVNC's own, and
//! the security-analysis PDF cited in `docs/dev/design-notes.md` (VNC client) could not be text-extracted
//! here, so every detail below needs re-verification against a live RealVNC server:
//!
//! 1. Server public key: `u32` key length in bits (TigerVNC accepts 1024..=8192), then modulus
//!    and public exponent, each big-endian and `ceil(bits / 8)` bytes long.
//! 2. Client public key in the same layout. rfbproto allows a size different from the
//!    server's; this client uses [`CLIENT_KEY_BITS`] (TigerVNC mirrors the server's size).
//! 3. Server random: `u16` length (must equal the client key's byte size) + EME-PKCS1-v1_5
//!    ciphertext under the client key. The client sends its random the same way under the
//!    server key. Randoms are 16 bytes; for the `_256` variants 32 bytes (TigerVNC
//!    `keySize / 8`; rfbproto only says "identical" to RA2).
//! 4. Session keys: client-to-server = H(ServerRandom || ClientRandom), server-to-client =
//!    H(ClientRandom || ServerRandom); H = SHA-1 truncated to 16 bytes (AES-128) or SHA-256
//!    (AES-256) for `_256`.
//! 5. Every later message is AES-EAX: `u16` big-endian length (also the associated data),
//!    ciphertext, 16-byte tag; the nonce is a 16-byte little-endian per-direction counter
//!    starting at zero. TigerVNC sends at most 8192 plaintext bytes per message.
//! 6. Hash check: the server sends H(ServerKey || ClientKey), the client sends
//!    H(ClientKey || ServerKey), keys in their wire encoding (`4 + 2 * ceil(bits / 8)` bytes);
//!    a mismatch aborts.
//! 7. Subtype (`u8`): 1 = username and password, 2 = password only.
//! 8. Credentials: `u8` username length, username, `u8` password length, password.
//! 9. RA2/RA2_256 keep the EAX layer for the rest of the session (SecurityResult included);
//!    RA2ne variants drop it right after the credentials.
//!
//! The RA2r two-step types (13, 133) are not implemented.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use aes::{Aes128, Aes256};
use eax::Eax;
use eax::aead::{AeadInOut, KeyInit};
use rand::Rng;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Encrypt, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroizing;

use super::SecurityType;
use super::credentials::Credentials;
use super::stream::SecureStream;
use super::trust::{Fingerprint, IdentityKind, PresentedIdentity, ServerIdentity, ServerTrust};
use crate::error::RfbError;

/// Smallest server key accepted (TigerVNC `MinKeyLength`).
pub const MIN_KEY_BITS: u32 = 1024;
/// Largest server key accepted (TigerVNC `MaxKeyLength`; also the `rsa` crate's limit).
pub const MAX_KEY_BITS: u32 = 8192;
/// Size of the per-connection client key.
pub const CLIENT_KEY_BITS: usize = 2048;
/// Largest plaintext this client puts in one EAX message (TigerVNC `MaxMessageSize`).
pub const MAX_MESSAGE_LEN: usize = 8192;

const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 2;
const SUBTYPE_USER_PASS: u8 = 1;
const SUBTYPE_PASS: u8 = 2;

/// The four implemented RSA-AES variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ra2Variant {
    Ra2,
    Ra2ne,
    Ra2_256,
    Ra2ne256,
}

impl Ra2Variant {
    pub const ALL: [Self; 4] = [Self::Ra2, Self::Ra2ne, Self::Ra2_256, Self::Ra2ne256];

    pub fn id(self) -> u8 {
        match self {
            Self::Ra2 => 5,
            Self::Ra2ne => 6,
            Self::Ra2_256 => 129,
            Self::Ra2ne256 => 130,
        }
    }

    pub fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|variant| variant.id() == id)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ra2 => "RA2",
            Self::Ra2ne => "RA2ne",
            Self::Ra2_256 => "RA2_256",
            Self::Ra2ne256 => "RA2ne_256",
        }
    }

    /// RA2/RA2_256 encrypt the whole session; the `ne` variants only the handshake.
    pub fn encrypts_session(self) -> bool {
        matches!(self, Self::Ra2 | Self::Ra2_256)
    }

    fn wide(self) -> bool {
        matches!(self, Self::Ra2_256 | Self::Ra2ne256)
    }

    /// Length of each random, the AES key and the hash (16/16/20 or 32/32/32 bytes).
    fn random_len(self) -> usize {
        if self.wide() { 32 } else { 16 }
    }

    fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        if self.wide() {
            let mut hasher = Sha256::new();
            parts.iter().for_each(|part| hasher.update(part));
            hasher.finalize().to_vec()
        } else {
            let mut hasher = Sha1::new();
            parts.iter().for_each(|part| hasher.update(part));
            hasher.finalize().to_vec()
        }
    }

    fn hash_len(self) -> usize {
        if self.wide() { 32 } else { 20 }
    }

    /// Session keys (client-to-server, server-to-client) as the module doc describes (key derivation).
    pub(crate) fn session_keys(
        self,
        server_random: &[u8],
        client_random: &[u8],
    ) -> (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>) {
        let len = self.random_len();
        let mut client_key = self.hash(&[server_random, client_random]);
        let mut server_key = self.hash(&[client_random, server_random]);
        client_key.truncate(len);
        server_key.truncate(len);
        (Zeroizing::new(client_key), Zeroizing::new(server_key))
    }
}

/// Registry metadata for one RSA-AES variant.
#[derive(Debug, Clone, Copy)]
pub struct Ra2Security(pub Ra2Variant);

impl SecurityType for Ra2Security {
    fn id(&self) -> u8 {
        self.0.id()
    }

    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn is_weak(&self) -> bool {
        !self.0.encrypts_session()
    }

    fn preference(&self) -> u8 {
        match self.0 {
            Ra2Variant::Ra2_256 => 95,
            Ra2Variant::Ra2 => 90,
            Ra2Variant::Ra2ne256 => 60,
            Ra2Variant::Ra2ne => 55,
        }
    }

    fn authenticates_server(&self) -> bool {
        true
    }
}

/// An RSA public key in RA2 wire form: bit length, then modulus and exponent padded to
/// `ceil(bits / 8)` bytes each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireKey {
    bits: u32,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl WireKey {
    /// Reads a key, rejecting sizes outside [`MIN_KEY_BITS`]..=[`MAX_KEY_BITS`] before
    /// allocating.
    pub async fn read<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Self, RfbError> {
        let bits = stream.read_u32().await?;
        if !(MIN_KEY_BITS..=MAX_KEY_BITS).contains(&bits) {
            return Err(RfbError::SecurityHandshakeFailed(format!(
                "RA2 server key length {bits} bits is outside {MIN_KEY_BITS}..={MAX_KEY_BITS}"
            )));
        }
        let len = bits.div_ceil(8) as usize;
        let mut modulus = vec![0u8; len];
        let mut exponent = vec![0u8; len];
        stream.read_exact(&mut modulus).await?;
        stream.read_exact(&mut exponent).await?;
        Ok(Self {
            bits,
            modulus,
            exponent,
        })
    }

    pub fn from_public_key(key: &RsaPublicKey) -> Self {
        let bits = key.n().bit_width();
        let len = bits.div_ceil(8) as usize;
        Self {
            bits,
            modulus: pad_be(&key.n_bytes(), len),
            exponent: pad_be(&key.e_bytes(), len),
        }
    }

    pub fn byte_len(&self) -> usize {
        self.modulus.len()
    }

    /// The wire encoding, which is also the hash and fingerprint input.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 2 * self.byte_len());
        out.extend_from_slice(&self.bits.to_be_bytes());
        out.extend_from_slice(&self.modulus);
        out.extend_from_slice(&self.exponent);
        out
    }

    pub fn to_public_key(&self) -> Result<RsaPublicKey, RfbError> {
        let invalid = |why: &str| RfbError::SecurityHandshakeFailed(format!("RA2 key {why}"));
        let n = BoxedUint::from_be_slice(&self.modulus, self.bits.div_ceil(8) * 8)
            .map_err(|_| invalid("modulus does not fit its length"))?;
        // The declared length only bounds the field; the modulus itself must not be tiny.
        if n.bit_width() < MIN_KEY_BITS {
            return Err(invalid("modulus is shorter than the minimum key size"));
        }
        let e = trimmed(&self.exponent);
        if e.len() > 8 {
            return Err(invalid("exponent is too large"));
        }
        let mut e_bytes = [0u8; 8];
        e_bytes[8 - e.len()..].copy_from_slice(e);
        let e = BoxedUint::from(u64::from_be_bytes(e_bytes));
        RsaPublicKey::new(n, e).map_err(|err| invalid(&format!("is invalid: {err}")))
    }

    /// The identity presented to [`ServerTrust`].
    fn identity(&self, host: &str, port: u16) -> PresentedIdentity {
        let bytes = self.to_bytes();
        let sha1 = Sha1::digest(&bytes);
        let display = sha1[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join("-");
        PresentedIdentity {
            host: host.to_owned(),
            port,
            kind: IdentityKind::Ra2PublicKey,
            fingerprint: Fingerprint::of(&bytes),
            display_fingerprint: display,
            chain_error: None,
        }
    }
}

fn trimmed(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn pad_be(bytes: &[u8], len: usize) -> Vec<u8> {
    let bytes = trimmed(bytes);
    let mut out = vec![0u8; len.saturating_sub(bytes.len())];
    out.extend_from_slice(bytes);
    out
}

/// Runs the whole RSA-AES exchange after the security type was selected, returning the stream
/// the rest of the session uses (EAX-wrapped for RA2/RA2_256, plain for the `ne` variants).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn negotiate<S>(
    mut stream: S,
    variant: Ra2Variant,
    credentials: &Credentials,
    trust: &ServerTrust,
    host: &str,
    port: u16,
    client_key: Option<Arc<RsaPrivateKey>>,
) -> Result<(SecureStream<S>, ServerIdentity), RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_key = WireKey::read(&mut stream).await?;
    let identity = server_key.identity(host, port);
    let accepted = ServerIdentity::from(&identity);
    trust.verify(identity, false).await?;

    let client_key = match client_key {
        Some(key) => key,
        None => Arc::new(
            tokio::task::spawn_blocking(|| RsaPrivateKey::new(&mut rand::rng(), CLIENT_KEY_BITS))
                .await
                .map_err(|e| RfbError::SecurityHandshakeFailed(format!("RA2 key task: {e}")))?
                .map_err(|e| RfbError::SecurityHandshakeFailed(format!("RA2 client key: {e}")))?,
        ),
    };
    let mut client_random = Zeroizing::new(vec![0u8; variant.random_len()]);
    rand::rng().fill_bytes(&mut client_random);

    let stream = exchange(
        stream,
        variant,
        credentials,
        &server_key,
        &client_key,
        &client_random,
    )
    .await?;
    Ok((stream, accepted))
}

/// Everything after the server key was trusted (module doc). Split out so tests can
/// fix the client key and random.
pub(crate) async fn exchange<S>(
    mut stream: S,
    variant: Ra2Variant,
    credentials: &Credentials,
    server_key: &WireKey,
    client_key: &RsaPrivateKey,
    client_random: &[u8],
) -> Result<SecureStream<S>, RfbError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let failed = |why: String| RfbError::SecurityHandshakeFailed(format!("RA2: {why}"));
    let password = credentials
        .password()
        .ok_or_else(|| RfbError::Authentication("RA2 requires a password".into()))?;
    let server_public = server_key.to_public_key()?;
    let client_wire = WireKey::from_public_key(&client_key.to_public_key());

    stream.write_all(&client_wire.to_bytes()).await?;
    let encrypted = server_public
        .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, client_random)
        .map_err(|e| failed(format!("encrypting the client random: {e}")))?;
    let encrypted = pad_be(&encrypted, server_key.byte_len());
    stream.write_u16(wire_u16(encrypted.len())?).await?;
    stream.write_all(&encrypted).await?;
    stream.flush().await?;

    let len = usize::from(stream.read_u16().await?);
    if len != client_wire.byte_len() {
        return Err(failed(format!(
            "server random length {len} does not match the client key size {}",
            client_wire.byte_len()
        )));
    }
    let mut encrypted = vec![0u8; len];
    stream.read_exact(&mut encrypted).await?;
    let server_random = Zeroizing::new(
        client_key
            .decrypt_blinded(&mut rand::rng(), Pkcs1v15Encrypt, &encrypted)
            .map_err(|_| failed("could not decrypt the server random".into()))?,
    );
    if server_random.len() != variant.random_len() {
        return Err(failed(format!(
            "server random is {} bytes, expected {}",
            server_random.len(),
            variant.random_len()
        )));
    }

    let (send_key, receive_key) = variant.session_keys(&server_random, client_random);
    let mut secure = Ra2Stream::new(stream, &send_key, &receive_key)?;

    let server_bytes = server_key.to_bytes();
    let client_bytes = client_wire.to_bytes();
    secure
        .write_all(&variant.hash(&[&client_bytes, &server_bytes]))
        .await?;
    secure.flush().await?;
    let mut server_hash = vec![0u8; variant.hash_len()];
    secure.read_exact(&mut server_hash).await?;
    if !bool::from(server_hash.ct_eq(&variant.hash(&[&server_bytes, &client_bytes]))) {
        return Err(failed(
            "server key hash mismatch (possible interception)".into(),
        ));
    }

    let subtype = secure.read_u8().await?;
    let username: &[u8] = match subtype {
        SUBTYPE_USER_PASS => credentials
            .username()
            .ok_or_else(|| RfbError::Authentication("RA2 server requires a username".into()))?
            .as_bytes(),
        SUBTYPE_PASS => &[],
        other => return Err(failed(format!("unknown subtype {other}"))),
    };
    let mut message = Zeroizing::new(Vec::with_capacity(2 + username.len() + password.len()));
    for field in [username, password] {
        let len = u8::try_from(field.len()).map_err(|_| {
            RfbError::Authentication("RA2 username and password are limited to 255 bytes".into())
        })?;
        message.push(len);
        message.extend_from_slice(field);
    }
    secure.write_all(&message).await?;
    secure.flush().await?;

    if variant.encrypts_session() {
        Ok(SecureStream::Ra2(Box::new(secure)))
    } else {
        Ok(SecureStream::Plain(secure.into_inner()?))
    }
}

fn wire_u16(len: usize) -> Result<u16, RfbError> {
    u16::try_from(len)
        .map_err(|_| RfbError::SecurityHandshakeFailed(format!("RA2 field of {len} bytes")))
}

enum EaxCipher {
    Aes128(Box<Eax<Aes128>>),
    Aes256(Box<Eax<Aes256>>),
}

/// One direction of the EAX layer: cipher plus message counter (the nonce).
struct EaxChannel {
    cipher: EaxCipher,
    counter: u128,
}

impl EaxChannel {
    fn new(key: &[u8]) -> Result<Self, RfbError> {
        let cipher = match key.len() {
            16 => EaxCipher::Aes128(Box::new(
                Eax::<Aes128>::new_from_slice(key).map_err(|_| bad_key())?,
            )),
            32 => EaxCipher::Aes256(Box::new(
                Eax::<Aes256>::new_from_slice(key).map_err(|_| bad_key())?,
            )),
            _ => return Err(bad_key()),
        };
        Ok(Self { cipher, counter: 0 })
    }

    fn next_nonce(&mut self) -> eax::Nonce<eax::cipher::consts::U16> {
        let nonce = self.counter.to_le_bytes().into();
        self.counter = self.counter.wrapping_add(1);
        nonce
    }

    /// Frames `plaintext` (at most `u16::MAX` bytes) as header + ciphertext + tag.
    fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let header = u16::try_from(plaintext.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "RA2 message too long"))?
            .to_be_bytes();
        let nonce = self.next_nonce();
        let mut frame = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
        frame.extend_from_slice(&header);
        frame.extend_from_slice(plaintext);
        let body = &mut frame[HEADER_LEN..];
        let tag = match &self.cipher {
            EaxCipher::Aes128(c) => c.encrypt_inout_detached(&nonce, &header, body.into()),
            EaxCipher::Aes256(c) => c.encrypt_inout_detached(&nonce, &header, body.into()),
        }
        .map_err(|_| io::Error::other("RA2 encryption failed"))?;
        frame.extend_from_slice(&tag);
        Ok(frame)
    }

    /// Authenticates and decrypts a complete frame in place, returning the plaintext.
    fn open(&mut self, frame: &mut [u8]) -> io::Result<Vec<u8>> {
        let (header, rest) = frame.split_at_mut(HEADER_LEN);
        let (body, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        let tag = eax::Tag::<eax::cipher::consts::U16>::try_from(&*tag)
            .map_err(|_| io::Error::other("RA2 tag length"))?;
        let nonce = self.next_nonce();
        match &self.cipher {
            EaxCipher::Aes128(c) => c.decrypt_inout_detached(&nonce, header, body.into(), &tag),
            EaxCipher::Aes256(c) => c.decrypt_inout_detached(&nonce, header, body.into(), &tag),
        }
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "RA2 message failed authentication",
            )
        })?;
        Ok(body.to_vec())
    }
}

fn bad_key() -> RfbError {
    RfbError::SecurityHandshakeFailed("RA2 session key has an invalid length".into())
}

/// The RA2 AES-EAX layer over a byte stream (the module doc's message framing). Reads never pull more bytes
/// from `inner` than the current frame needs, so [`Self::into_inner`] can hand the stream back
/// at a message boundary (RA2ne).
pub struct Ra2Stream<S> {
    inner: S,
    reader: EaxChannel,
    writer: EaxChannel,
    frame: Vec<u8>,
    frame_len: usize,
    plain: Vec<u8>,
    plain_pos: usize,
    out: Vec<u8>,
    out_pos: usize,
}

impl<S> Ra2Stream<S> {
    /// Wraps `inner`; `send_key` encrypts outgoing and `receive_key` decrypts incoming messages
    /// (16 bytes for AES-128, 32 for AES-256).
    pub fn new(inner: S, send_key: &[u8], receive_key: &[u8]) -> Result<Self, RfbError> {
        Ok(Self {
            inner,
            reader: EaxChannel::new(receive_key)?,
            writer: EaxChannel::new(send_key)?,
            frame: Vec::new(),
            frame_len: HEADER_LEN,
            plain: Vec::new(),
            plain_pos: 0,
            out: Vec::new(),
            out_pos: 0,
        })
    }

    /// Returns the underlying stream; fails if decrypted data is unread, a frame is half read
    /// or written data is unflushed.
    pub fn into_inner(self) -> Result<S, RfbError> {
        if self.plain_pos < self.plain.len() || !self.frame.is_empty() || !self.out.is_empty() {
            return Err(RfbError::Protocol(
                "RA2 layer removed with buffered data".into(),
            ));
        }
        Ok(self.inner)
    }
}

impl<S: AsyncWrite + Unpin> Ra2Stream<S> {
    /// Writes out the pending frame.
    pub(crate) fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Ra2Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain.len() {
                let n = buf.remaining().min(this.plain.len() - this.plain_pos);
                buf.put_slice(&this.plain[this.plain_pos..this.plain_pos + n]);
                this.plain_pos += n;
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            while this.frame.len() < this.frame_len {
                let mut chunk = [0u8; 4096];
                let want = (this.frame_len - this.frame.len()).min(chunk.len());
                let mut read = ReadBuf::new(&mut chunk[..want]);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                if read.filled().is_empty() {
                    return Poll::Ready(if this.frame.is_empty() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::UnexpectedEof.into())
                    });
                }
                this.frame.extend_from_slice(read.filled());
                if this.frame_len == HEADER_LEN && this.frame.len() == HEADER_LEN {
                    let len = usize::from(u16::from_be_bytes([this.frame[0], this.frame[1]]));
                    this.frame_len = HEADER_LEN + len + TAG_LEN;
                }
            }
            this.plain = this.reader.open(&mut this.frame)?;
            this.plain_pos = 0;
            this.frame.clear();
            this.frame_len = HEADER_LEN;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Ra2Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_MESSAGE_LEN);
        this.out = this.writer.seal(&buf[..n])?;
        this.out_pos = 0;
        // Push the frame out now; if the transport is full it goes on the next write/flush.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    //! The handshake fixture below is built by hand from the byte layout in the module docs.
    //! Its correctness depends on unverified third-party sources (rfbproto's community
    //! description and TigerVNC's implementation, not RealVNC): if RealVNC's real servers
    //! differ, these tests still pass while interop fails.

    use super::*;
    use rsa::pkcs8::DecodePrivateKey;

    // Test-only 1024-bit keys generated with
    // `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -outform DER`.
    fn server_private() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_der(include_bytes!("../../tests/fixtures/ra2-server-key.der"))
            .unwrap()
    }

    fn client_private() -> RsaPrivateKey {
        RsaPrivateKey::from_pkcs8_der(include_bytes!("../../tests/fixtures/ra2-client-key.der"))
            .unwrap()
    }

    /// EAX test vector 2 from Bellare, Rogaway, Wagner, "The EAX Mode of Operation",
    /// Appendix G (key, nonce, header, message F7FB -> 19DD + tag).
    #[test]
    fn eax_wiring_matches_the_published_eax_paper_vector() {
        let key = hex::decode("91945D3F4DCBEE0BF45EF52255F095A4").unwrap();
        let nonce = hex::decode("BECAF043B0A23D843194BA972C66DEBD").unwrap();
        let header = hex::decode("FA3BFD4806EB53FA").unwrap();
        let cipher = Eax::<Aes128>::new_from_slice(&key).unwrap();
        let mut body = hex::decode("F7FB").unwrap();
        let tag = cipher
            .encrypt_inout_detached(
                nonce.as_slice().try_into().unwrap(),
                &header,
                body.as_mut_slice().into(),
            )
            .unwrap();
        assert_eq!(body, hex::decode("19DD").unwrap());
        assert_eq!(
            tag.to_vec(),
            hex::decode("5C4C9331049D0BDAB0277408F67967E5").unwrap()
        );
    }

    /// Expected keys computed with `openssl dgst -sha1` / `-sha256` over the concatenated
    /// randoms (0x22 x N = server random, 0x11 x N = client random).
    #[test]
    fn session_keys_follow_the_documented_derivation() {
        let (c2s, s2c) = Ra2Variant::Ra2.session_keys(&[0x22; 16], &[0x11; 16]);
        assert_eq!(*c2s, hex::decode(RA2_C2S).unwrap());
        assert_eq!(*s2c, hex::decode(RA2_S2C).unwrap());
        let (c2s, s2c) = Ra2Variant::Ra2_256.session_keys(&[0x22; 32], &[0x11; 32]);
        assert_eq!(*c2s, hex::decode(RA2_256_C2S).unwrap());
        assert_eq!(*s2c, hex::decode(RA2_256_S2C).unwrap());
    }

    const RA2_C2S: &str = "a37a9f4cbbb7371a9d1c346f8fc14844";
    const RA2_S2C: &str = "a53c841c050d07751069c759a160360c";
    const RA2_256_C2S: &str = "adfafc05aac733fe9509f43bd1d158c882890351c7f343634c8ef9ea42cdb505";
    const RA2_256_S2C: &str = "5189c77d29fe5d546a045ec46986852785fea5c13ac7da9c115ff5fb6edf817c";

    #[test]
    fn wire_keys_round_trip_and_pad_to_the_modulus_length() {
        let public = server_private().to_public_key();
        let wire = WireKey::from_public_key(&public);
        assert_eq!(wire.bits, 1024);
        assert_eq!(wire.byte_len(), 128);
        let bytes = wire.to_bytes();
        assert_eq!(bytes.len(), 4 + 2 * 128);
        assert_eq!(&bytes[..4], &1024u32.to_be_bytes());
        // e = 65537 left-padded to 128 bytes.
        assert_eq!(&bytes[4 + 128..4 + 128 + 125], &[0u8; 125][..]);
        assert_eq!(&bytes[bytes.len() - 3..], &[0x01, 0x00, 0x01]);
        assert_eq!(wire.to_public_key().unwrap(), public);

        // A declared 1024-bit key whose modulus is tiny, or whose exponent is huge, is refused.
        let mut tiny = wire.clone();
        tiny.modulus = pad_be(&[0x0F], 128);
        assert!(tiny.to_public_key().is_err());
        let mut huge_e = wire.clone();
        huge_e.exponent = vec![0xFF; 128];
        assert!(huge_e.to_public_key().is_err());
    }

    #[tokio::test]
    async fn out_of_range_server_key_lengths_are_rejected_before_allocating() {
        for bits in [0u32, 512, 1023, 8193, u32::MAX] {
            let mut input: &[u8] = &bits.to_be_bytes();
            let err = WireKey::read(&mut input).await.unwrap_err();
            assert!(
                matches!(err, RfbError::SecurityHandshakeFailed(_)),
                "{bits}"
            );
        }
    }

    /// The "server" side of the fixture, written directly against the documented layout with
    /// the `eax` crate (not [`Ra2Stream`]) so the client's framing is checked independently.
    struct FixtureServer {
        variant: Ra2Variant,
        send: Eax<Aes128>,
        receive: Eax<Aes128>,
        send_counter: u128,
        receive_counter: u128,
    }

    impl FixtureServer {
        fn frame(&mut self, plaintext: &[u8]) -> Vec<u8> {
            let header = (plaintext.len() as u16).to_be_bytes();
            let mut body = plaintext.to_vec();
            let nonce = self.send_counter.to_le_bytes();
            self.send_counter += 1;
            let tag = self
                .send
                .encrypt_inout_detached(&nonce.into(), &header, body.as_mut_slice().into())
                .unwrap();
            [&header[..], &body, &tag].concat()
        }

        async fn read_frame<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> Vec<u8> {
            let len = usize::from(stream.read_u16().await.unwrap());
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.unwrap();
            let mut tag = [0u8; 16];
            stream.read_exact(&mut tag).await.unwrap();
            let nonce = self.receive_counter.to_le_bytes();
            self.receive_counter += 1;
            self.receive
                .decrypt_inout_detached(
                    &nonce.into(),
                    &(len as u16).to_be_bytes(),
                    body.as_mut_slice().into(),
                    &tag.into(),
                )
                .expect("client frame authenticates");
            body
        }
    }

    async fn run_fixture(
        variant: Ra2Variant,
        subtype: u8,
    ) -> (SecureStream<tokio::io::DuplexStream>, Vec<u8>) {
        assert!(!variant.wide(), "fixture covers the AES-128 variants");
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let server_key = server_private();
        let client_key = client_private();
        let server_wire = WireKey::from_public_key(&server_key.to_public_key());
        let client_random = [0x11u8; 16];
        let server_random = [0x22u8; 16];

        let server = tokio::spawn({
            let server_wire = server_wire.clone();
            async move {
                // Client public key: u32 bits, modulus, exponent.
                let client_wire = WireKey::read(&mut server_io).await.unwrap();
                // Client random: u16 length + PKCS#1 v1.5 ciphertext under the server key.
                let len = usize::from(server_io.read_u16().await.unwrap());
                assert_eq!(len, 128);
                let mut encrypted = vec![0u8; len];
                server_io.read_exact(&mut encrypted).await.unwrap();
                let got_client_random = server_key.decrypt(Pkcs1v15Encrypt, &encrypted).unwrap();
                assert_eq!(got_client_random, client_random);
                // Server random under the client key.
                let encrypted = client_wire
                    .to_public_key()
                    .unwrap()
                    .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, &server_random)
                    .unwrap();
                server_io.write_u16(128).await.unwrap();
                server_io.write_all(&pad_be(&encrypted, 128)).await.unwrap();

                // Keys from the documented derivation, computed here with SHA-1 directly.
                let c2s = &Sha1::digest([&server_random[..], &client_random].concat())[..16];
                let s2c = &Sha1::digest([&client_random[..], &server_random].concat())[..16];
                let mut fixture = FixtureServer {
                    variant,
                    send: Eax::<Aes128>::new_from_slice(s2c).unwrap(),
                    receive: Eax::<Aes128>::new_from_slice(c2s).unwrap(),
                    send_counter: 0,
                    receive_counter: 0,
                };
                let server_bytes = server_wire.to_bytes();
                let client_bytes = client_wire.to_bytes();
                let client_hash = fixture.read_frame(&mut server_io).await;
                assert_eq!(
                    client_hash,
                    Sha1::digest([&client_bytes[..], &server_bytes].concat()).to_vec()
                );
                let server_hash = Sha1::digest([&server_bytes[..], &client_bytes].concat());
                let frame = fixture.frame(&server_hash);
                server_io.write_all(&frame).await.unwrap();
                let frame = fixture.frame(&[subtype]);
                server_io.write_all(&frame).await.unwrap();
                let credentials = fixture.read_frame(&mut server_io).await;
                // SecurityResult OK: encrypted for RA2, plain for RA2ne.
                if fixture.variant.encrypts_session() {
                    let frame = fixture.frame(&0u32.to_be_bytes());
                    server_io.write_all(&frame).await.unwrap();
                } else {
                    server_io.write_u32(0).await.unwrap();
                }
                credentials
            }
        });

        let credentials = Credentials::new()
            .with_username("alice")
            .with_password("s3cret");
        let stream = exchange(
            client_io,
            variant,
            &credentials,
            &server_wire,
            &client_key,
            &client_random,
        )
        .await
        .unwrap();
        (stream, server.await.unwrap())
    }

    #[tokio::test]
    async fn ra2_round_trips_the_synthetic_handshake_fixture_and_stays_encrypted() {
        let (mut stream, credentials) = run_fixture(Ra2Variant::Ra2, SUBTYPE_USER_PASS).await;
        assert_eq!(credentials, b"\x05alice\x06s3cret");
        assert!(matches!(stream, SecureStream::Ra2(_)));
        assert_eq!(stream.read_u32().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn ra2ne_drops_the_encryption_layer_after_the_credentials() {
        let (mut stream, credentials) = run_fixture(Ra2Variant::Ra2ne, SUBTYPE_PASS).await;
        assert_eq!(credentials, b"\x00\x06s3cret");
        assert!(matches!(stream, SecureStream::Plain(_)));
        assert_eq!(stream.read_u32().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_wrong_server_key_hash_aborts_before_credentials_are_sent() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let server_key = server_private();
        let server_wire = WireKey::from_public_key(&server_key.to_public_key());
        let server = tokio::spawn(async move {
            let client_wire = WireKey::read(&mut server_io).await.unwrap();
            let len = usize::from(server_io.read_u16().await.unwrap());
            let mut encrypted = vec![0u8; len];
            server_io.read_exact(&mut encrypted).await.unwrap();
            let client_random = server_key.decrypt(Pkcs1v15Encrypt, &encrypted).unwrap();
            let server_random = [0x22u8; 16];
            let encrypted = client_wire
                .to_public_key()
                .unwrap()
                .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, &server_random)
                .unwrap();
            server_io.write_u16(128).await.unwrap();
            server_io.write_all(&pad_be(&encrypted, 128)).await.unwrap();
            let (c2s, s2c) = Ra2Variant::Ra2.session_keys(&server_random, &client_random);
            let mut secure = Ra2Stream::new(server_io, &s2c, &c2s).unwrap();
            let mut client_hash = [0u8; 20];
            secure.read_exact(&mut client_hash).await.unwrap();
            // A man in the middle substituting keys cannot produce the right hash.
            secure.write_all(&[0xAB; 20]).await.unwrap();
            secure.write_all(&[SUBTYPE_PASS]).await.unwrap();
            secure.flush().await.unwrap();
            let mut rest = Vec::new();
            let _ = secure.read_to_end(&mut rest).await;
            rest
        });
        let err = exchange(
            client_io,
            Ra2Variant::Ra2,
            &Credentials::new().with_password("s3cret"),
            &server_wire,
            &client_private(),
            &[0x11; 16],
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RfbError::SecurityHandshakeFailed(m) if m.contains("hash")));
        assert!(server.await.unwrap().is_empty(), "no credentials were sent");
    }

    #[tokio::test]
    async fn ra2_stream_splits_large_writes_and_rejects_tampered_frames() {
        let (a, b) = tokio::io::duplex(1 << 16);
        let key = [7u8; 16];
        let mut writer = Ra2Stream::new(a, &key, &key).unwrap();
        let mut reader = Ra2Stream::new(b, &key, &key).unwrap();
        let payload: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
        writer.write_all(&payload).await.unwrap();
        writer.flush().await.unwrap();
        let mut got = vec![0u8; payload.len()];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        // Flip one ciphertext bit in transit: the reader must refuse the frame.
        let (a, mut b) = tokio::io::duplex(1 << 16);
        let mut writer = Ra2Stream::new(a, &key, &key).unwrap();
        writer.write_all(b"hello").await.unwrap();
        writer.flush().await.unwrap();
        let mut frame = [0u8; 2 + 5 + 16];
        b.read_exact(&mut frame).await.unwrap();
        frame[3] ^= 1;
        let (c, mut d) = tokio::io::duplex(64);
        d.write_all(&frame).await.unwrap();
        let mut reader = Ra2Stream::new(c, &key, &key).unwrap();
        let err = reader.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn a_truncated_frame_is_an_eof_error_not_a_hang() {
        let (c, mut d) = tokio::io::duplex(64);
        d.write_all(&[0x00, 0x10, 1, 2, 3]).await.unwrap();
        drop(d);
        let key = [7u8; 16];
        let mut reader = Ra2Stream::new(c, &key, &key).unwrap();
        let err = reader.read_u8().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
