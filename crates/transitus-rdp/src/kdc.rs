//! The network half of Kerberos during NLA: CredSSP (sspi) negotiates Kerberos when it finds a
//! KDC for the user's realm (`SSPI_KDC_URL`, krb5.conf or DNS) and asks this client to carry
//! its KDC messages; otherwise it uses NTLM, which needs no network. Only direct TCP and UDP
//! to the KDC are supported: a KDC proxy (HTTPS, MS-KKDCP) would need an HTTP client with the
//! same certificate validation as the RDP connection, which is a follow-up (see the crate docs).

use std::time::Duration;

use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::sspi::network_client::NetworkProtocol;
use ironrdp_connector::{ConnectorResult, custom_err, general_err};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};

use crate::config::Credentials;

/// Longest KDC reply accepted.
const MAX_REPLY: usize = 64 * 1024;
/// How long one KDC exchange may take.
const KDC_TIMEOUT: Duration = Duration::from_secs(10);
const KERBEROS_PORT: u16 = 88;

/// The Kerberos realm of an account: its domain (`CORP\user`) or the UPN suffix
/// (`user@corp.example`), upper-cased; `None` for a bare user name (NTLM only).
pub(crate) fn realm(credentials: &Credentials) -> Option<String> {
    credentials
        .domain()
        .or_else(|| {
            credentials
                .username()
                .rsplit_once('@')
                .map(|(_, realm)| realm)
        })
        .filter(|realm| !realm.is_empty())
        .map(str::to_uppercase)
}

#[derive(Debug, Default)]
pub(crate) struct KdcClient;

impl ironrdp_tokio::NetworkClient for KdcClient {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        let host = request
            .url
            .host_str()
            .ok_or_else(|| general_err!("the KDC address has no host"))?
            .to_owned();
        let port = request.url.port().unwrap_or(KERBEROS_PORT);
        let exchange = async {
            match request.protocol {
                NetworkProtocol::Tcp => tcp(&host, port, &request.data).await,
                NetworkProtocol::Udp => udp(&host, port, &request.data).await,
                NetworkProtocol::Http | NetworkProtocol::Https => {
                    Err(general_err!("KDC proxy (HTTP) is not supported"))
                }
            }
        };
        tokio::time::timeout(KDC_TIMEOUT, exchange)
            .await
            .map_err(|_| general_err!("the KDC did not answer in time"))?
    }
}

/// Kerberos over TCP: `data` already carries its 4-byte length prefix, and so must the reply
/// sspi gets back.
async fn tcp(host: &str, port: u16, data: &[u8]) -> ConnectorResult<Vec<u8>> {
    let mut stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| custom_err!("connect to the KDC", e))?;
    stream
        .write_all(data)
        .await
        .map_err(|e| custom_err!("send to the KDC", e))?;
    let len = stream
        .read_u32()
        .await
        .map_err(|e| custom_err!("read the KDC reply", e))?;
    let len = usize::try_from(len)
        .ok()
        .filter(|len| *len <= MAX_REPLY)
        .ok_or_else(|| general_err!("the KDC reply is too large"))?;
    let mut reply = vec![0; len + 4];
    reply[..4].copy_from_slice(&u32::try_from(len).unwrap_or(0).to_be_bytes());
    stream
        .read_exact(&mut reply[4..])
        .await
        .map_err(|e| custom_err!("read the KDC reply", e))?;
    Ok(reply)
}

/// Kerberos over UDP: one datagram each way (sspi strips nothing, the datagram is the message).
async fn udp(host: &str, port: u16, data: &[u8]) -> ConnectorResult<Vec<u8>> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .map_err(|e| custom_err!("open a UDP socket", e))?;
    socket
        .connect((host, port))
        .await
        .map_err(|e| custom_err!("connect to the KDC", e))?;
    socket
        .send(data)
        .await
        .map_err(|e| custom_err!("send to the KDC", e))?;
    let mut reply = vec![0; MAX_REPLY];
    let n = socket
        .recv(&mut reply)
        .await
        .map_err(|e| custom_err!("read the KDC reply", e))?;
    reply.truncate(n);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use ironrdp_tokio::NetworkClient as _;
    use tokio::net::TcpListener;

    use super::*;

    fn request(protocol: NetworkProtocol, url: &str, data: &[u8]) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: url.parse().expect("url"),
            data: data.to_vec(),
        }
    }

    #[tokio::test]
    async fn a_tcp_exchange_keeps_the_length_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let kdc = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut asked = [0; 7];
            socket.read_exact(&mut asked).await.expect("read");
            socket
                .write_all(&[0, 0, 0, 2, 0xAB, 0xCD])
                .await
                .expect("write");
            asked
        });

        let reply = KdcClient
            .send(&request(
                NetworkProtocol::Tcp,
                &format!("tcp://127.0.0.1:{port}"),
                &[0, 0, 0, 3, 1, 2, 3],
            ))
            .await
            .expect("reply");

        assert_eq!(reply, [0, 0, 0, 2, 0xAB, 0xCD]);
        assert_eq!(kdc.await.expect("kdc"), [0, 0, 0, 3, 1, 2, 3]);
    }

    #[test]
    fn the_realm_comes_from_the_domain_or_the_upn_suffix() {
        let realm = |account: &str| {
            realm(&Credentials::new(
                account,
                transitus_core::logging::Secret::new(String::new()),
            ))
        };
        assert_eq!(realm(r"corp\alice").as_deref(), Some("CORP"));
        assert_eq!(realm("alice@corp.example").as_deref(), Some("CORP.EXAMPLE"));
        assert_eq!(realm("alice"), None);
        assert_eq!(realm("alice@"), None);
    }

    #[tokio::test]
    async fn a_kdc_proxy_is_refused() {
        let result = KdcClient
            .send(&request(
                NetworkProtocol::Https,
                "https://kdc.example/KdcProxy",
                &[1],
            ))
            .await;
        assert!(result.is_err());
    }
}
