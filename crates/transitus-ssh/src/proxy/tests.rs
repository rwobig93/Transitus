use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

use super::*;

fn credentials(username: &str, password: &str) -> ProxyCredentials {
    ProxyCredentials::new(username, Secret::new(password.to_owned()))
}

fn complete(buf: &[u8]) -> HttpConnectResponse {
    match parse_http_connect_response(buf).expect("parses") {
        HttpParse::Complete(response) => response,
        HttpParse::Incomplete => panic!("incomplete: {buf:?}"),
    }
}

/// Deterministic byte noise (xorshift) so the no-panic sweeps need no RNG dependency.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.max(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[test]
fn connect_request_formats_authority_and_basic_auth() {
    let request = http_connect_request("bastion.example", 22, None).unwrap();
    assert_eq!(
        &request[..],
        b"CONNECT bastion.example:22 HTTP/1.1\r\nHost: bastion.example:22\r\n\r\n"
    );
    let request = http_connect_request("::1", 2222, None).unwrap();
    assert!(request.starts_with(b"CONNECT [::1]:2222 HTTP/1.1\r\n"));
    let request = http_connect_request("[fe80::1]", 22, None).unwrap();
    assert!(request.starts_with(b"CONNECT [fe80::1]:22 HTTP/1.1\r\n"));

    // RFC 7617 section 2 example: Aladdin / open sesame.
    let request =
        http_connect_request("10.0.0.5", 22, Some(&credentials("Aladdin", "open sesame"))).unwrap();
    let text = String::from_utf8(request.to_vec()).unwrap();
    assert!(
        text.contains("\r\nProxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"),
        "{text}"
    );
}

#[test]
fn connect_request_rejects_injection_and_bad_credentials() {
    for host in [
        "",
        "evil\r\nX-Injected: 1",
        "host name",
        "host/path",
        "user@host",
        "[not-v6]",
        "h\0st",
        &"a".repeat(MAX_HOST_LEN + 1),
    ] {
        assert!(
            matches!(
                http_connect_request(host, 22, None),
                Err(ProxyError::InvalidTarget(_))
            ),
            "{host:?} should be rejected"
        );
    }
    assert!(matches!(
        http_connect_request("host", 0, None),
        Err(ProxyError::InvalidTarget(_))
    ));
    assert!(matches!(
        http_connect_request("host", 22, Some(&credentials("a:b", "pw"))),
        Err(ProxyError::InvalidCredentials(_))
    ));
    assert!(matches!(
        http_connect_request("host", 22, Some(&credentials("a", "p\r\nw"))),
        Err(ProxyError::InvalidCredentials(_))
    ));
}

#[test]
fn parses_success_and_auth_challenges() {
    let response = complete(b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-x\r\n");
    assert_eq!(response.status, 200);
    assert_eq!(response.reason, "Connection established");
    assert_eq!(response.head_len, 39);

    let response = complete(
        b"HTTP/1.0 407 Proxy Authentication Required\r\n\
          Proxy-Authenticate: Basic realm=\"corp\"\r\n\
          proxy-authenticate: NTLM\r\n\
          Content-Length: 0\r\n\r\n",
    );
    assert_eq!(response.status, 407);
    assert_eq!(response.auth_schemes, ["Basic", "NTLM"]);

    // Bare LF line endings and an empty reason are accepted (RFC 9112 section 2.2).
    let response = complete(b"HTTP/1.1 200\nVia: proxy\n\n");
    assert_eq!((response.status, response.reason.as_str()), (200, ""));
    assert_eq!(response.head_len, 25);
}

#[test]
fn reports_incomplete_until_the_blank_line() {
    let full = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n";
    for len in 0..full.len() {
        assert_eq!(
            parse_http_connect_response(&full[..len]).unwrap(),
            HttpParse::Incomplete,
            "prefix of {len} bytes"
        );
    }
    assert!(matches!(
        parse_http_connect_response(full).unwrap(),
        HttpParse::Complete(_)
    ));
}

#[test]
fn malformed_responses_fail_closed() {
    let cases: &[&[u8]] = &[
        b"SSH-2.0-OpenSSH\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 099 Low\r\n\r\n",
        b"HTTP/1.1 600 High\r\n\r\n",
        b"HTTP/1.1 200OK\r\n\r\n",
        b"HTTP/1.1 200 O\rK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: a\x01b\r\n\r\n",
        b"HTTP/1.1 200 \x1b[31mOK\r\n\r\n",
    ];
    for case in cases {
        assert!(
            parse_http_connect_response(case).is_err(),
            "{:?} should be rejected",
            String::from_utf8_lossy(case)
        );
    }
}

#[test]
fn oversized_heads_and_header_floods_are_bounded() {
    let mut endless = b"HTTP/1.1 200 OK\r\n".to_vec();
    while endless.len() < MAX_HTTP_RESPONSE_HEAD {
        endless.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaa\r\n");
    }
    assert!(matches!(
        parse_http_connect_response(&endless),
        Err(ProxyError::ResponseTooLarge { .. })
    ));

    let mut flood = b"HTTP/1.1 200 OK\r\n".to_vec();
    for _ in 0..=MAX_HTTP_HEADERS {
        flood.extend_from_slice(b"X: y\r\n");
    }
    flood.extend_from_slice(b"\r\n");
    assert!(matches!(
        parse_http_connect_response(&flood),
        Err(ProxyError::Malformed("too many response headers"))
    ));
}

#[test]
fn reason_phrases_are_sanitized_and_bounded() {
    let mut response = b"HTTP/1.1 502 ".to_vec();
    response.extend_from_slice(&[0xC3, 0xA9]);
    response.extend(std::iter::repeat_n(b'x', 400));
    response.extend_from_slice(b"\r\n\r\n");
    let parsed = complete(&response);
    assert!(parsed.reason.starts_with("??x"));
    assert!(parsed.reason.len() <= MAX_REASON_CHARS + 3);
}

#[test]
fn parsers_never_panic_on_noise_or_truncation() {
    let seeds: Vec<Vec<u8>> = vec![
        b"HTTP/1.1 407 Nope\r\nProxy-Authenticate: Basic\r\n\r\n".to_vec(),
        vec![
            5, 0, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 22,
        ],
        vec![
            5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 22,
        ],
        vec![0, 90, 0, 22, 127, 0, 0, 1],
    ];
    let mut inputs = Vec::new();
    for seed in &seeds {
        for len in 0..=seed.len() {
            inputs.push(seed[..len].to_vec());
        }
    }
    for seed in 1..400u64 {
        let len = usize::try_from(seed % 300).unwrap();
        let mut input = noise(seed, len);
        // Bias some inputs towards valid prefixes so the deeper branches run too.
        match seed % 4 {
            0 => input
                .splice(0..0, b"HTTP/1.1 200 ".iter().copied())
                .for_each(drop),
            1 => input.splice(0..0, [5u8, 0]).for_each(drop),
            _ => {}
        }
        inputs.push(input);
    }
    for input in &inputs {
        let _ = parse_http_connect_response(input);
        let _ = parse_socks5_reply(input);
        let _ = parse_socks5_method_selection(input, true);
        let _ = parse_socks5_auth_reply(input);
        let _ = parse_socks4_reply(input);
        if let Ok(Socks5Parse::Incomplete { total }) = parse_socks5_reply(input) {
            assert!(total > input.len() && total <= 4 + 1 + 255 + 2);
        }
    }
}

#[test]
fn socks5_requests_encode_every_address_type() {
    assert_eq!(socks5_greeting(false), [5, 1, 0]);
    assert_eq!(socks5_greeting(true), [5, 2, 0, 2]);
    assert_eq!(
        socks5_connect_request("192.0.2.1", 22).unwrap(),
        [5, 1, 0, 1, 192, 0, 2, 1, 0, 22]
    );
    let v6 = socks5_connect_request("::1", 443).unwrap();
    assert_eq!(&v6[..4], [5, 1, 0, 4]);
    assert_eq!(v6.len(), 4 + 16 + 2);
    assert_eq!(&v6[20..], 443u16.to_be_bytes());
    assert_eq!(
        socks5_connect_request("db.internal", 5432).unwrap(),
        [
            &[5, 1, 0, 3, 11][..],
            b"db.internal",
            &5432u16.to_be_bytes()
        ]
        .concat()
    );
    let auth = socks5_auth_request(&credentials("user", "pw")).unwrap();
    assert_eq!(&auth[..], [&[1, 4][..], b"user", &[2], b"pw"].concat());
    assert!(socks5_auth_request(&credentials("", "pw")).is_err());
    assert!(socks5_auth_request(&credentials(&"u".repeat(256), "pw")).is_err());
}

#[test]
fn socks5_replies_parse_and_fail_closed() {
    assert_eq!(
        parse_socks5_method_selection(&[5, 0], false).unwrap(),
        Socks5Method::NoAuth
    );
    assert_eq!(
        parse_socks5_method_selection(&[5, 2], true).unwrap(),
        Socks5Method::UsernamePassword
    );
    assert!(matches!(
        parse_socks5_method_selection(&[5, 2], false),
        Err(ProxyError::Malformed(_))
    ));
    assert!(matches!(
        parse_socks5_method_selection(&[5, 0xFF], false),
        Err(ProxyError::AuthRequired { .. })
    ));
    assert!(matches!(
        parse_socks5_method_selection(&[5, 0xFF], true),
        Err(ProxyError::NoAcceptableAuth)
    ));
    assert!(parse_socks5_method_selection(&[4, 0], false).is_err());
    assert!(parse_socks5_auth_reply(&[1, 0]).is_ok());
    assert!(matches!(
        parse_socks5_auth_reply(&[1, 1]),
        Err(ProxyError::AuthRejected { .. })
    ));

    assert_eq!(
        parse_socks5_reply(&[5, 0, 0, 1]).unwrap(),
        Socks5Parse::Incomplete { total: 5 }
    );
    assert_eq!(
        parse_socks5_reply(&[5, 0, 0, 3, 4]).unwrap(),
        Socks5Parse::Incomplete { total: 11 }
    );
    assert_eq!(
        parse_socks5_reply(&[5, 0, 0, 3, 4, b'h', b'o', b's', b't', 0, 80]).unwrap(),
        Socks5Parse::Complete {
            bound: SocksBound::Name("host".into(), 80),
            len: 11
        }
    );
    assert_eq!(
        parse_socks5_reply(&[5, 0, 0, 1, 10, 0, 0, 1, 0, 22, 0xAA]).unwrap(),
        Socks5Parse::Complete {
            bound: SocksBound::V4(Ipv4Addr::new(10, 0, 0, 1), 22),
            len: 10
        }
    );
    assert!(matches!(
        parse_socks5_reply(&[5, 5]),
        Err(ProxyError::SocksRefused { code: 5, .. })
    ));
    assert!(parse_socks5_reply(&[5, 0, 0, 9, 0]).is_err());
    assert!(parse_socks5_reply(&[5, 0, 0, 3, 0, 0, 0]).is_err());
    assert!(parse_socks5_reply(&[4]).is_err());
}

#[test]
fn socks5_reply_unsupported_address_type_is_named() {
    assert!(matches!(
        parse_socks5_reply(&[5, 0, 0, 9, 0, 0, 0, 0, 0]),
        Err(ProxyError::Malformed("unsupported SOCKS5 address type"))
    ));
}

#[test]
fn socks5_reply_empty_domain_is_named() {
    assert!(matches!(
        parse_socks5_reply(&[5, 0, 0, 3, 0, 0, 0]),
        Err(ProxyError::Malformed("empty SOCKS5 bound host name"))
    ));
}

#[test]
fn socks4_requests_and_replies() {
    assert_eq!(
        socks4_connect_request(false, "10.1.2.3", 22, "alice").unwrap(),
        [&[4, 1, 0, 22, 10, 1, 2, 3][..], b"alice", &[0]].concat()
    );
    assert_eq!(
        socks4_connect_request(true, "host.lan", 22, "").unwrap(),
        [&[4, 1, 0, 22, 0, 0, 0, 1, 0][..], b"host.lan", &[0]].concat()
    );
    assert!(socks4_connect_request(false, "host.lan", 22, "").is_err());
    assert!(socks4_connect_request(true, "::1", 22, "").is_err());
    for socks4a in [false, true] {
        for host in ["0.0.0.1", "0.0.0.5", "0.0.0.255"] {
            assert!(
                matches!(
                    socks4_connect_request(socks4a, host, 22, ""),
                    Err(ProxyError::InvalidTarget(_))
                ),
                "{host} socks4a={socks4a}"
            );
        }
        for (host, octets) in [
            ("0.0.0.0", [0, 0, 0, 0]),
            ("0.0.1.5", [0, 0, 1, 5]),
            ("10.0.0.5", [10, 0, 0, 5]),
        ] {
            assert_eq!(
                socks4_connect_request(socks4a, host, 22, "").unwrap(),
                [&[4, 1, 0, 22][..], &octets, &[0]].concat(),
                "{host} socks4a={socks4a}"
            );
        }
    }
    assert!(socks4_connect_request(true, "host", 22, "a\0b").is_err());

    assert!(parse_socks4_reply(&[0, 90, 0, 0, 0, 0, 0, 0]).is_ok());
    assert!(matches!(
        parse_socks4_reply(&[0, 91, 0, 0, 0, 0, 0, 0]),
        Err(ProxyError::SocksRefused { code: 91, .. })
    ));
    assert!(parse_socks4_reply(&[4, 90, 0, 0, 0, 0, 0, 0]).is_err());
    assert!(parse_socks4_reply(&[0, 7, 0, 0, 0, 0, 0, 0]).is_err());
    assert!(parse_socks4_reply(&[0, 90]).is_err());
}

#[test]
fn credentials_debug_reveals_nothing() {
    let rendered = format!("{:?}", credentials("alice", "hunter2"));
    assert!(!rendered.contains("alice") && !rendered.contains("hunter2"));
    let client =
        ProxyClient::new(ProxyProtocol::Socks5).with_credentials(credentials("alice", "hunter2"));
    let rendered = format!("{client:?}");
    assert!(!rendered.contains("alice") && !rendered.contains("hunter2"));
}

#[tokio::test]
async fn http_handshake_replays_tunnel_bytes_sent_with_the_response() {
    let (client_end, mut proxy_end) = duplex(4096);
    let proxy = tokio::spawn(async move {
        let mut request = vec![0u8; 256];
        let read = proxy_end.read(&mut request).await.unwrap();
        request.truncate(read);
        proxy_end
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nSSH-2.0-banner\r\n")
            .await
            .unwrap();
        let mut echo = [0u8; 4];
        proxy_end.read_exact(&mut echo).await.unwrap();
        (request, echo)
    });
    let mut tunnel = ProxyClient::new(ProxyProtocol::HttpConnect)
        .with_credentials(credentials("u", "p"))
        .handshake(client_end, "target", 22)
        .await
        .unwrap();
    let mut banner = [0u8; 16];
    tunnel.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0-banner\r\n");
    tunnel.write_all(b"ping").await.unwrap();
    let (request, echo) = proxy.await.unwrap();
    assert!(request.starts_with(b"CONNECT target:22 HTTP/1.1\r\n"));
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn http_handshake_reports_rejections_without_waiting_for_close() {
    for (credentials, expect_rejected) in [(None, false), (Some(credentials("u", "p")), true)] {
        let (client_end, mut proxy_end) = duplex(4096);
        tokio::spawn(async move {
            let mut request = [0u8; 256];
            let _ = proxy_end.read(&mut request).await;
            let _ = proxy_end
                .write_all(b"HTTP/1.1 407 Auth\r\nProxy-Authenticate: Basic realm=x\r\n\r\n")
                .await;
            // Keep the connection open: the client must not wait for EOF.
            std::future::pending::<()>().await;
        });
        let mut client = ProxyClient::new(ProxyProtocol::HttpConnect);
        if let Some(credentials) = credentials {
            client = client.with_credentials(credentials);
        }
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.handshake(client_end, "target", 22),
        )
        .await
        .expect("no hang");
        match result {
            Err(ProxyError::AuthRejected { schemes }) if expect_rejected => {
                assert_eq!(schemes, ["Basic"]);
            }
            Err(ProxyError::AuthRequired { schemes }) if !expect_rejected => {
                assert_eq!(schemes, ["Basic"]);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn socks5_handshake_authenticates_and_reads_exact_reply() {
    let (client_end, mut proxy_end) = duplex(4096);
    let proxy = tokio::spawn(async move {
        let mut greeting = [0u8; 4];
        proxy_end.read_exact(&mut greeting).await.unwrap();
        proxy_end.write_all(&[5, 2]).await.unwrap();
        let mut auth = [0u8; 3 + 4 + 2];
        proxy_end.read_exact(&mut auth).await.unwrap();
        proxy_end.write_all(&[1, 0]).await.unwrap();
        let mut connect = [0u8; 5 + 4 + 2];
        proxy_end.read_exact(&mut connect).await.unwrap();
        // Bound address as a host name, followed immediately by tunnel data.
        proxy_end
            .write_all(&[5, 0, 0, 3, 2, b'o', b'k', 0, 1, b'!'])
            .await
            .unwrap();
        (greeting, auth, connect)
    });
    let mut tunnel = ProxyClient::new(ProxyProtocol::Socks5)
        .with_credentials(credentials("user", "pw"))
        .handshake(client_end, "host", 22)
        .await
        .unwrap();
    let mut first = [0u8; 1];
    tunnel.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"!");
    let (greeting, auth, connect) = proxy.await.unwrap();
    assert_eq!(greeting, [5, 2, 0, 2]);
    assert_eq!(&auth[..], [&[1, 4][..], b"user", &[2], b"pw"].concat());
    assert_eq!(&connect[..5], [5, 1, 0, 3, 4]);
}

#[tokio::test]
async fn prefixed_stream_replays_then_reads_inner() {
    let (a, mut b) = duplex(64);
    b.write_all(b"-inner").await.unwrap();
    drop(b);
    let mut stream = PrefixedStream::new(b"prefix".to_vec(), a);
    assert_eq!(stream.buffered(), b"prefix");
    let mut small = [0u8; 3];
    stream.read_exact(&mut small).await.unwrap();
    assert_eq!(&small, b"pre");
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"fix-inner");
}
