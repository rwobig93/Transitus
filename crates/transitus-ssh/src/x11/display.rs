//! Finding the local X server: `DISPLAY` parsing, endpoints and the `Xauthority` cookie.
//!
//! - Linux (and other Unix): `DISPLAY=:N` is the socket `/tmp/.X11-unix/XN`; `host:N` is TCP
//!   port `6000+N` on `host`. X11 and XWayland both work.
//! - Windows has no built-in X server, so the address comes from settings
//!   ([`X11ForwardConfig::display_override`](super::X11ForwardConfig)) or `DISPLAY`, and always
//!   resolves to TCP (`:0` means `127.0.0.1:6000`, the VcXsrv/X410 default). The explicit form
//!   `tcp:HOST:PORT` names the port directly.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::error::X11Error;
use super::proto::{MAX_AUTH_DATA_LEN, MIT_MAGIC_COOKIE};

/// First TCP port of the X display range (`6000 + display number`).
pub const X_TCP_BASE_PORT: u16 = 6000;
/// Directory holding the local X sockets on Unix.
pub const X_UNIX_SOCKET_DIR: &str = "/tmp/.X11-unix";
/// Bound on connecting to the local X server.
pub const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// `Xauthority` files larger than this are ignored (a real one is a few hundred bytes).
const MAX_XAUTHORITY_LEN: u64 = 1 << 20;
/// Entries read from an `Xauthority` file.
const MAX_XAUTHORITY_ENTRIES: usize = 1024;
const FAMILY_LOCAL: u16 = 256;
const FAMILY_WILD: u16 = 65535;

/// Byte stream to an X server.
pub trait XStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> XStream for T {}
/// A boxed [`XStream`].
pub type BoxedXStream = Box<dyn XStream>;

/// Where the local X server listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum X11Endpoint {
    /// A Unix domain socket (Unix only).
    Unix(PathBuf),
    Tcp {
        host: String,
        port: u16,
    },
}

impl fmt::Display for X11Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unix(path) => write!(f, "{}", path.display()),
            Self::Tcp { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Self::Tcp { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

impl X11Endpoint {
    /// Connects to the server. The caller bounds the wait (see [`LOCAL_CONNECT_TIMEOUT`]).
    pub async fn connect(&self) -> std::io::Result<BoxedXStream> {
        match self {
            Self::Tcp { host, port } => {
                let stream = TcpStream::connect((host.as_str(), *port)).await?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Self::Unix(path) => Ok(Box::new(tokio::net::UnixStream::connect(path).await?)),
            #[cfg(not(unix))]
            Self::Unix(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Unix sockets are not available on this platform",
            )),
        }
    }

    /// [`X11Endpoint::connect`] within [`LOCAL_CONNECT_TIMEOUT`], with a descriptive error.
    pub async fn connect_bounded(&self) -> Result<BoxedXStream, X11Error> {
        let unreachable = |reason: String| X11Error::LocalServerUnreachable {
            endpoint: self.to_string(),
            reason,
        };
        match tokio::time::timeout(LOCAL_CONNECT_TIMEOUT, self.connect()).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(err)) => Err(unreachable(err.to_string())),
            Err(_) => Err(unreachable("timed out".into())),
        }
    }
}

/// A parsed display string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDisplay {
    pub endpoint: X11Endpoint,
    /// The display number, when known (used to pick the `Xauthority` entry).
    pub display_number: Option<u32>,
}

/// Parses a display string: `:N[.S]`, `unix:N[.S]`, `host:N[.S]`, `[v6]:N[.S]` or
/// `tcp:HOST:PORT`. With `unix_sockets`, a local display (`:N`, `unix:N`) is a Unix socket;
/// otherwise it is TCP on `127.0.0.1`.
pub fn parse_display(value: &str, unix_sockets: bool) -> Result<ParsedDisplay, X11Error> {
    let invalid = || X11Error::InvalidDisplay(value.chars().take(64).collect());
    let value = value.trim();
    if value.is_empty() || value.len() > 300 || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    if let Some(target) = value.strip_prefix("tcp:") {
        let (host, port) = split_host_port(target).ok_or_else(invalid)?;
        let port: u16 = port.parse().map_err(|_| invalid())?;
        if port == 0 || !valid_host(host) {
            return Err(invalid());
        }
        return Ok(ParsedDisplay {
            endpoint: X11Endpoint::Tcp {
                host: host.to_owned(),
                port,
            },
            display_number: port.checked_sub(X_TCP_BASE_PORT).map(u32::from),
        });
    }
    let (host, rest) = value.rsplit_once(':').ok_or_else(invalid)?;
    let number = rest.split('.').next().unwrap_or_default();
    if rest.split('.').count() > 2 || rest.split('.').any(|part| part.is_empty()) {
        return Err(invalid());
    }
    let number: u32 = number.parse().map_err(|_| invalid())?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let endpoint = if host.is_empty() || host == "unix" {
        if unix_sockets {
            X11Endpoint::Unix(Path::new(X_UNIX_SOCKET_DIR).join(format!("X{number}")))
        } else {
            tcp_endpoint("127.0.0.1", number).ok_or_else(invalid)?
        }
    } else {
        if !valid_host(host) {
            return Err(invalid());
        }
        tcp_endpoint(host, number).ok_or_else(invalid)?
    };
    Ok(ParsedDisplay {
        endpoint,
        display_number: Some(number),
    })
}

fn tcp_endpoint(host: &str, display: u32) -> Option<X11Endpoint> {
    let port = u16::try_from(display.checked_add(u32::from(X_TCP_BASE_PORT))?).ok()?;
    Some(X11Endpoint::Tcp {
        host: host.to_owned(),
        port,
    })
}

fn split_host_port(target: &str) -> Option<(&str, &str)> {
    let (host, port) = target.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Some((host, port))
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '%'))
}

/// One record of an `Xauthority` file.
pub struct XauthEntry {
    pub family: u16,
    pub address: Vec<u8>,
    /// Display number as ASCII digits (empty in wildcard entries).
    pub number: Vec<u8>,
    pub name: Vec<u8>,
    pub data: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for XauthEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XauthEntry")
            .field("family", &self.family)
            .field("number", &String::from_utf8_lossy(&self.number))
            .finish_non_exhaustive()
    }
}

/// Parses an `Xauthority` file (big-endian, `u16`-prefixed fields). Reading stops at the first
/// truncated or oversized record, so a damaged file yields the entries before the damage.
/// Never panics; bounded by [`MAX_XAUTHORITY_ENTRIES`] and the input length.
pub fn parse_xauthority(bytes: &[u8]) -> Vec<XauthEntry> {
    fn take<'a>(input: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (head, tail) = input.split_at_checked(len)?;
        *input = tail;
        Some(head)
    }
    fn take_u16(input: &mut &[u8]) -> Option<u16> {
        let bytes = take(input, 2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }
    fn take_field<'a>(input: &mut &'a [u8], max: usize) -> Option<&'a [u8]> {
        let len = usize::from(take_u16(input)?);
        if len > max {
            return None;
        }
        take(input, len)
    }
    fn entry(input: &mut &[u8]) -> Option<XauthEntry> {
        let family = take_u16(input)?;
        let address = take_field(input, 255)?.to_vec();
        let number = take_field(input, 16)?.to_vec();
        let name = take_field(input, 64)?.to_vec();
        let data = Zeroizing::new(take_field(input, MAX_AUTH_DATA_LEN)?.to_vec());
        Some(XauthEntry {
            family,
            address,
            number,
            name,
            data,
        })
    }

    let mut input = bytes;
    let mut entries = Vec::new();
    while !input.is_empty() && entries.len() < MAX_XAUTHORITY_ENTRIES {
        let Some(parsed) = entry(&mut input) else {
            break;
        };
        entries.push(parsed);
    }
    entries
}

/// The `MIT-MAGIC-COOKIE-1` for `display_number`. Entries for other displays and other
/// protocols never match; among matches a wildcard entry, then one for `hostname`, then the
/// first wins.
pub fn find_cookie(
    entries: &[XauthEntry],
    display_number: u32,
    hostname: Option<&str>,
) -> Option<Zeroizing<Vec<u8>>> {
    let number = display_number.to_string();
    let matching: Vec<&XauthEntry> = entries
        .iter()
        .filter(|e| e.name == MIT_MAGIC_COOKIE && !e.data.is_empty())
        .filter(|e| e.number.is_empty() || e.number == number.as_bytes())
        .collect();
    let preferred = matching
        .iter()
        .find(|e| e.family == FAMILY_WILD)
        .or_else(|| {
            hostname.and_then(|host| {
                matching
                    .iter()
                    .find(|e| e.family == FAMILY_LOCAL && e.address == host.as_bytes())
            })
        })
        .or_else(|| matching.first());
    preferred.map(|e| Zeroizing::new(e.data.to_vec()))
}

/// The inputs to local display discovery, separated from the process environment so tests
/// (and callers with their own settings) can supply them.
#[derive(Clone, Debug, Default)]
pub struct X11Environment {
    /// The `DISPLAY` value.
    pub display: Option<String>,
    /// The `Xauthority` file to read the real cookie from.
    pub xauthority: Option<PathBuf>,
    /// This machine's name, matching `Local` `Xauthority` entries.
    pub hostname: Option<String>,
}

impl X11Environment {
    /// `DISPLAY`, `XAUTHORITY` (else `~/.Xauthority`) and the host name from the process
    /// environment.
    pub fn from_process() -> Self {
        let text = |name: &str| std::env::var_os(name).and_then(|value| value.into_string().ok());
        let xauthority = std::env::var_os("XAUTHORITY")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(|home| PathBuf::from(home).join(".Xauthority"))
            });
        let hostname = text("HOSTNAME")
            .or_else(|| text("COMPUTERNAME"))
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .map(|name| name.trim().to_owned())
            });
        Self {
            display: text("DISPLAY").filter(|display| !display.is_empty()),
            xauthority,
            hostname: hostname.filter(|name| !name.is_empty()),
        }
    }
}

/// The local X server a session forwards to: where it is and the cookie it expects.
#[derive(Clone)]
pub struct LocalX11Server {
    pub endpoint: X11Endpoint,
    /// The server's real cookie; `None` when it needs none (or none was found).
    pub cookie: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for LocalX11Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalX11Server")
            .field("endpoint", &self.endpoint)
            .field("has_cookie", &self.cookie.is_some())
            .finish()
    }
}

impl LocalX11Server {
    pub fn new(endpoint: X11Endpoint, cookie: Option<Vec<u8>>) -> Self {
        Self {
            endpoint,
            cookie: cookie.map(Zeroizing::new),
        }
    }

    /// Resolves the local server from `display_override` (settings) or else `environment`'s
    /// `DISPLAY`, and looks its cookie up in the `Xauthority` file. Does not connect.
    pub async fn discover(
        display_override: Option<&str>,
        environment: &X11Environment,
    ) -> Result<Self, X11Error> {
        let display = display_override
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or(environment.display.as_deref())
            .ok_or_else(|| {
                X11Error::NoLocalServer(if cfg!(windows) {
                    "no X server address is configured; start an X server such as VcXsrv or X410 and set its address in the settings".into()
                } else {
                    "DISPLAY is not set; start an X server or run from a graphical session".into()
                })
            })?;
        let parsed = parse_display(display, cfg!(unix))?;
        let cookie = match (&environment.xauthority, parsed.display_number) {
            (Some(path), Some(number)) => {
                read_cookie(path.clone(), number, environment.hostname.clone()).await
            }
            _ => None,
        };
        Ok(Self {
            endpoint: parsed.endpoint,
            cookie,
        })
    }
}

/// Reads `path` (bounded) and returns the cookie for `display_number`; any read problem means
/// "no cookie" (the server may not need one, and a wrong or absent one fails at connect).
async fn read_cookie(
    path: PathBuf,
    display_number: u32,
    hostname: Option<String>,
) -> Option<Zeroizing<Vec<u8>>> {
    tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(path).ok()?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(MAX_XAUTHORITY_LEN).read_to_end(&mut bytes).ok()?;
        find_cookie(
            &parse_xauthority(&bytes),
            display_number,
            hostname.as_deref(),
        )
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp(host: &str, port: u16) -> X11Endpoint {
        X11Endpoint::Tcp {
            host: host.into(),
            port,
        }
    }

    #[test]
    fn local_display_is_a_unix_socket_on_unix_and_loopback_tcp_elsewhere() {
        let unix = parse_display(":1", true).unwrap();
        assert_eq!(
            unix.endpoint,
            X11Endpoint::Unix(Path::new("/tmp/.X11-unix/X1").to_path_buf())
        );
        assert_eq!(unix.display_number, Some(1));
        assert_eq!(
            parse_display("unix:0.0", true).unwrap().endpoint,
            X11Endpoint::Unix(Path::new("/tmp/.X11-unix/X0").to_path_buf())
        );
        assert_eq!(
            parse_display(":0", false).unwrap().endpoint,
            tcp("127.0.0.1", 6000)
        );
    }

    #[test]
    fn host_displays_map_to_tcp_ports() {
        assert_eq!(
            parse_display("localhost:10.0", true).unwrap().endpoint,
            tcp("localhost", 6010)
        );
        assert_eq!(
            parse_display("[::1]:2", false).unwrap().endpoint,
            tcp("::1", 6002)
        );
        assert_eq!(
            parse_display("tcp:192.168.1.5:6001", true).unwrap(),
            ParsedDisplay {
                endpoint: tcp("192.168.1.5", 6001),
                display_number: Some(1),
            }
        );
        assert_eq!(
            parse_display("tcp:xhost:7000", true)
                .unwrap()
                .display_number,
            Some(1000)
        );
        assert_eq!(
            parse_display("tcp:xhost:80", true).unwrap().display_number,
            None
        );
    }

    #[test]
    fn rejects_malformed_displays() {
        for bad in [
            "",
            " ",
            "nocolon",
            ":",
            ":x",
            ":1.",
            ":1.2.3",
            "host:-1",
            "tcp:host",
            "tcp:h:0",
            "tcp::80",
            "tcp:h:99999",
            "bad host:0",
            "ho\tst:0",
            "host:70000",
        ] {
            assert!(
                parse_display(bad, true).is_err(),
                "{bad:?} must be rejected"
            );
        }
        let long = format!("{}:0", "h".repeat(400));
        assert!(parse_display(&long, true).is_err());
    }

    fn entry_bytes(family: u16, address: &[u8], number: &str, name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = family.to_be_bytes().to_vec();
        for field in [address, number.as_bytes(), name, data] {
            out.extend_from_slice(&(field.len() as u16).to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    #[test]
    fn xauthority_lookup_prefers_wildcard_then_hostname_then_first() {
        let mut file = entry_bytes(FAMILY_LOCAL, b"other", "0", MIT_MAGIC_COOKIE, &[1; 16]);
        file.extend(entry_bytes(
            FAMILY_LOCAL,
            b"mine",
            "0",
            MIT_MAGIC_COOKIE,
            &[2; 16],
        ));
        file.extend(entry_bytes(
            FAMILY_LOCAL,
            b"mine",
            "1",
            MIT_MAGIC_COOKIE,
            &[3; 16],
        ));
        file.extend(entry_bytes(
            FAMILY_LOCAL,
            b"mine",
            "0",
            b"XDM-AUTHORIZATION-1",
            &[4; 16],
        ));
        let entries = parse_xauthority(&file);
        assert_eq!(entries.len(), 4);
        assert_eq!(*find_cookie(&entries, 0, Some("mine")).unwrap(), [2; 16]);
        assert_eq!(*find_cookie(&entries, 0, None).unwrap(), [1; 16]);
        assert_eq!(*find_cookie(&entries, 1, None).unwrap(), [3; 16]);
        assert!(find_cookie(&entries, 5, Some("mine")).is_none());

        file.extend(entry_bytes(
            FAMILY_WILD,
            b"",
            "",
            MIT_MAGIC_COOKIE,
            &[9; 16],
        ));
        let entries = parse_xauthority(&file);
        assert_eq!(*find_cookie(&entries, 0, Some("mine")).unwrap(), [9; 16]);
    }

    #[test]
    fn damaged_xauthority_keeps_the_entries_before_the_damage() {
        let mut file = entry_bytes(FAMILY_LOCAL, b"h", "0", MIT_MAGIC_COOKIE, &[1; 16]);
        let good = file.len();
        file.extend(entry_bytes(
            FAMILY_LOCAL,
            b"h",
            "1",
            MIT_MAGIC_COOKIE,
            &[2; 16],
        ));
        file.truncate(good + 9);
        assert_eq!(parse_xauthority(&file).len(), 1);
        // An oversized length field is refused, not allocated.
        let mut oversized = entry_bytes(FAMILY_LOCAL, b"h", "0", MIT_MAGIC_COOKIE, &[1; 16]);
        oversized.extend_from_slice(&[0, 1, 0xff, 0xff]);
        assert_eq!(parse_xauthority(&oversized).len(), 1);
        assert!(parse_xauthority(&[]).is_empty());
        assert!(parse_xauthority(&[0]).is_empty());
    }

    #[test]
    fn xauthority_debug_output_hides_cookie_bytes() {
        let file = entry_bytes(FAMILY_LOCAL, b"h", "0", MIT_MAGIC_COOKIE, &[0xCD; 16]);
        let shown = format!("{:?}", parse_xauthority(&file));
        assert!(!shown.contains("205"));
    }

    #[tokio::test]
    async fn discovery_without_a_display_says_there_is_no_local_x_server() {
        let err = LocalX11Server::discover(None, &X11Environment::default())
            .await
            .unwrap_err();
        assert!(matches!(err, X11Error::NoLocalServer(_)), "{err}");
        // A blank override falls through to the environment (and then to the error).
        let err = LocalX11Server::discover(Some("  "), &X11Environment::default())
            .await
            .unwrap_err();
        assert!(matches!(err, X11Error::NoLocalServer(_)));
    }

    #[tokio::test]
    async fn discovery_prefers_the_override_and_reads_the_cookie_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("xauth");
        std::fs::write(
            &path,
            entry_bytes(FAMILY_LOCAL, b"box", "3", MIT_MAGIC_COOKIE, &[7; 16]),
        )
        .unwrap();
        let environment = X11Environment {
            display: Some(":9".into()),
            xauthority: Some(path),
            hostname: Some("box".into()),
        };
        let server = LocalX11Server::discover(Some("tcp:127.0.0.1:6003"), &environment)
            .await
            .unwrap();
        assert_eq!(server.endpoint, tcp("127.0.0.1", 6003));
        assert_eq!(**server.cookie.as_ref().unwrap(), [7; 16]);
        let format = format!("{server:?}");
        assert!(format.contains("has_cookie: true"));

        // The environment's display is used without an override, and a missing cookie file
        // just means no cookie.
        let environment = X11Environment {
            display: Some("localhost:3".into()),
            xauthority: Some(dir.path().join("missing")),
            hostname: None,
        };
        let server = LocalX11Server::discover(None, &environment).await.unwrap();
        assert_eq!(server.endpoint, tcp("localhost", 6003));
        assert!(server.cookie.is_none());
    }
}
