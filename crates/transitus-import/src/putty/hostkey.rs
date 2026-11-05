use base64ct::{Base64, Encoding};

use crate::error::{ImportError, Result};

const MAX_HOST_BYTES: usize = 255;
/// Hex digits of the largest number accepted (a 16384-bit RSA modulus is 4096).
const MAX_HEX_DIGITS: usize = 8192;

/// A host key PuTTY has stored as trusted. Parsing it never trusts it: it is a separate list
/// next to an import, and this crate has no code that writes a known-hosts store. A caller
/// shows each entry, and only for the ones the user confirms passes
/// [`PuttyHostKey::known_hosts_line`] to the SSH known-hosts store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PuttyHostKey {
    pub host: String,
    pub port: u16,
    /// PuTTY's key type id (`rsa2`, `ssh-ed25519`, `ecdsa-sha2-nistp256`, ...).
    pub algorithm: String,
    /// PuTTY's text form of the public key, for example `0x10001,0xC0FFEE...` (RSA).
    pub key: String,
}

/// A batch of host keys as OpenSSH `known_hosts` content.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostKeyLines {
    /// One line per key that converted, each ending in a line break.
    pub bytes: Vec<u8>,
    /// How many keys could not be converted (a key type or a host name `known_hosts` cannot
    /// hold); the others are not affected.
    pub skipped: usize,
}

impl PuttyHostKey {
    /// The `known_hosts` content of `keys`; a key that does not convert is counted, not fatal.
    pub fn known_hosts_lines(keys: &[Self]) -> HostKeyLines {
        let mut lines = HostKeyLines::default();
        for key in keys {
            match key.known_hosts_line() {
                Ok(line) => {
                    lines.bytes.extend_from_slice(line.as_bytes());
                    lines.bytes.push(b'\n');
                }
                Err(_) => lines.skipped += 1,
            }
        }
        lines
    }

    /// Builds an entry from PuTTY's `type@port:host` name and key text, as found in the
    /// registry value name or a line of `~/.putty/sshhostkeys`.
    pub fn from_entry(name: &str, key: &str) -> Result<Self> {
        let invalid = || ImportError::Malformed("PuTTY host key entry is not valid");
        let (algorithm, rest) = name.split_once('@').ok_or_else(invalid)?;
        let (port, host) = rest.split_once(':').ok_or_else(invalid)?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(invalid)?;
        let well_formed = !algorithm.is_empty()
            && !host.is_empty()
            && host.len() <= MAX_HOST_BYTES
            && algorithm.len() <= MAX_HOST_BYTES
            && !key.is_empty()
            && key.len() <= 2 * MAX_HEX_DIGITS
            && [name, key]
                .iter()
                .all(|text| !text.chars().any(char::is_control));
        if !well_formed {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            algorithm: algorithm.to_owned(),
            key: key.to_owned(),
        })
    }

    /// Parses `~/.putty/sshhostkeys`: one `type@port:host key` per line.
    pub fn parse_file(bytes: &[u8], limit: usize) -> Result<Vec<Self>> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ImportError::Malformed("PuTTY host key file is not valid UTF-8"))?;
        let mut keys = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            if keys.len() >= limit {
                return Err(ImportError::Malformed("too many PuTTY host keys"));
            }
            let (name, key) = line
                .split_once(' ')
                .ok_or(ImportError::Malformed("PuTTY host key line has no key"))?;
            keys.push(Self::from_entry(name, key)?);
        }
        Ok(keys)
    }

    /// The OpenSSH `known_hosts` line for this key (`host ssh-ed25519 AAAA...`, with
    /// `[host]:port` off port 22). Fails for key types OpenSSH-style stores do not take
    /// (DSA, Ed448) and for a host name that could inject patterns or a second entry.
    pub fn known_hosts_line(&self) -> Result<String> {
        let host = self.host.to_ascii_lowercase();
        let unsafe_host = host.starts_with(['@', '#'])
            || host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "*?!,[]|".contains(c));
        if unsafe_host {
            return Err(ImportError::Invalid(
                "a PuTTY host key has a host name known_hosts cannot hold".to_owned(),
            ));
        }
        let name = if self.port == 22 {
            host
        } else {
            format!("[{host}]:{}", self.port)
        };
        let (algorithm, blob) = self.blob()?;
        Ok(format!(
            "{name} {algorithm} {}",
            Base64::encode_string(&blob)
        ))
    }

    /// The SSH algorithm name and public key blob (RFC 4253) of this key.
    fn blob(&self) -> Result<(&'static str, Vec<u8>)> {
        let numbers = Numbers::parse(&self.key)?;
        match self.algorithm.as_str() {
            "rsa2" => {
                let [e, n] = numbers.exact::<2>()?;
                let mut wire = Wire::with_string(b"ssh-rsa");
                wire.mpint(e);
                wire.mpint(n);
                Ok(("ssh-rsa", wire.0))
            }
            "ssh-ed25519" => {
                let [x, y] = numbers.exact::<2>()?;
                Ok(("ssh-ed25519", ed25519_blob(x, y)?))
            }
            "ecdsa-sha2-nistp256" => ecdsa_blob("ecdsa-sha2-nistp256", "nistp256", 32, &numbers),
            "ecdsa-sha2-nistp384" => ecdsa_blob("ecdsa-sha2-nistp384", "nistp384", 48, &numbers),
            "ecdsa-sha2-nistp521" => ecdsa_blob("ecdsa-sha2-nistp521", "nistp521", 66, &numbers),
            _ => Err(ImportError::Invalid(
                "a PuTTY host key has a key type that cannot be converted".to_owned(),
            )),
        }
    }
}

fn bad_key() -> ImportError {
    ImportError::Invalid("a PuTTY host key has a malformed key".to_owned())
}

/// Ed25519 as PuTTY caches it is `0x<x>,0x<y>`; the SSH form is `y` little-endian with the
/// sign of `x` in the top bit (RFC 8032).
fn ed25519_blob(x: &[u8], y: &[u8]) -> Result<Vec<u8>> {
    if y.len() > 32 || (y.len() == 32 && y[0] & 0x80 != 0) {
        return Err(bad_key());
    }
    let mut point = [0u8; 32];
    for (slot, byte) in point.iter_mut().zip(y.iter().rev()) {
        *slot = *byte;
    }
    point[31] |= (x.last().copied().unwrap_or(0) & 1) << 7;
    let mut wire = Wire::with_string(b"ssh-ed25519");
    wire.string(&point);
    Ok(wire.0)
}

/// ECDSA as PuTTY caches it is `nistpNNN,0x<x>,0x<y>`; the SSH form is the uncompressed
/// point.
fn ecdsa_blob(
    algorithm: &'static str,
    curve: &str,
    size: usize,
    numbers: &Numbers,
) -> Result<(&'static str, Vec<u8>)> {
    if numbers.curve.as_deref() != Some(curve) {
        return Err(bad_key());
    }
    let [x, y] = numbers.exact::<2>()?;
    if x.len() > size || y.len() > size {
        return Err(bad_key());
    }
    let mut point = vec![0u8; 1 + 2 * size];
    point[0] = 4;
    point[1 + size - x.len()..1 + size].copy_from_slice(x);
    point[1 + 2 * size - y.len()..].copy_from_slice(y);
    let mut wire = Wire::with_string(algorithm.as_bytes());
    wire.string(curve.as_bytes());
    wire.string(&point);
    Ok((algorithm, wire.0))
}

/// The comma-separated numbers of a PuTTY key text, as big-endian bytes without leading
/// zeros, after an optional curve name.
struct Numbers {
    curve: Option<String>,
    values: Vec<Vec<u8>>,
}

impl Numbers {
    fn parse(text: &str) -> Result<Self> {
        let mut parts = text.split(',').peekable();
        let curve = parts
            .next_if(|part| !part.starts_with("0x"))
            .map(str::to_owned);
        let values = parts.map(Self::hex).collect::<Result<Vec<_>>>()?;
        Ok(Self { curve, values })
    }

    fn hex(part: &str) -> Result<Vec<u8>> {
        let digits = part.strip_prefix("0x").ok_or_else(bad_key)?;
        if digits.is_empty()
            || digits.len() > MAX_HEX_DIGITS
            || !digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad_key());
        }
        let padded = if digits.len() % 2 == 1 {
            format!("0{digits}")
        } else {
            digits.to_owned()
        };
        let bytes = (0..padded.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&padded[at..at + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()
            .map_err(|_| bad_key())?;
        let start = bytes.iter().take_while(|byte| **byte == 0).count();
        Ok(bytes[start..].to_vec())
    }

    fn exact<const N: usize>(&self) -> Result<[&[u8]; N]> {
        let slices: Vec<&[u8]> = self.values.iter().map(Vec::as_slice).collect();
        slices.try_into().map_err(|_| bad_key())
    }
}

/// RFC 4251 wire encoding.
struct Wire(Vec<u8>);

impl Wire {
    fn with_string(first: &[u8]) -> Self {
        let mut wire = Self(Vec::new());
        wire.string(first);
        wire
    }

    fn string(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(bytes);
    }

    /// An unsigned big-endian number as an `mpint`: a zero byte is prepended when the top
    /// bit is set, so it is never read as negative.
    fn mpint(&mut self, magnitude: &[u8]) {
        let pad = magnitude.first().is_some_and(|byte| byte & 0x80 != 0);
        let mut bytes = Vec::with_capacity(magnitude.len() + 1);
        if pad {
            bytes.push(0);
        }
        bytes.extend_from_slice(magnitude);
        self.string(&bytes);
    }
}
