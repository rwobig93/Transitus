//! Seed corpus generator and corpus replay test for the protocol targets (the protocol fuzz targets; test builds
//! only), next to `seeds.rs` which owns the terminal and SCP seeds.
//!
//! `cargo test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_protocol_seeds`
//! regenerates `fuzz/corpus/{ssh_known_hosts,ssh_proxy,ssh_socks,ssh_x11,transfer_names,
//! telnet_session,rdp_smartcard_decode,rdp_webauthn_decode,ftp_listing,scp_ls,rfb_cut_text,
//! script_rpc,script_manifest}/`
//! (`write_webauthn_seeds`, `write_ftp_seeds` and `write_scp_ls_seed_corpus` write one alone,
//! `write_clipboard_and_script_seeds` the last three).
//! The seeds are the vectors of the unit tests of the parsers (`known_hosts.rs`, `proxy.rs`,
//! `forward/socks.rs`, `x11/`, `transfer/paths.rs`, the telnet `iac` and `negotiate` tests,
//! `smartcard/decode.rs`, transitus-ftp `listing.rs` and `reply.rs`, `scp/shellfs/parse.rs`,
//! transitus-rfb `extended_clipboard.rs`, transitus-script `rpc/protocol.rs`; for
//! `rdp_webauthn_decode` the MS-RDPEWA example requests in `rdp_webauthn.rs`, for
//! `script_manifest` the comment headers of built-in and example scripts) laid out in each
//! target's input format. The always-on `protocol_corpora_replay_cleanly` test runs them, and
//! every saved reproducer under `fuzz/regressions/<target>/`, through the harnesses. It also
//! replays the committed `import_*` corpora (copies of the `transitus-import` fixtures, not
//! generated here).

use std::fs;
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use transitus_rfb::pseudo::extended_clipboard::{
    ClipboardFormat, ClipboardFormats, ClipboardItem, ExtendedClipboardMessage,
    MAX_EXTENDED_CLIPBOARD_LEN,
};

use crate::rdp_smartcard_decode::wrap;
use crate::ssh_known_hosts::SEED_KEY_LINE;
use crate::{
    ftp_listing, import_native, import_putty, import_remmina, import_securecrt,
    import_securecrt_xml, import_ssh_config, rdp_smartcard, rdp_smartcard_decode, rdp_webauthn,
    rfb_cut_text, scp_ls, script_manifest, script_rpc, ssh_known_hosts, ssh_proxy, ssh_socks,
    ssh_x11, telnet_session, transfer_names,
};

/// Same key as in `transitus-ssh/src/hostkey.rs` tests (RSA 1024, a legal but weak size).
const RSA_KEY_LINE: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0tm+LbBKtdcuIDe5HWEMA5CuEsIft/TvEopU2p6QRUYsyJMR4m4lF4sFQwpBE3vVbbCnA/zev56HMsKLpX4ZtBR4MuzoY3bc7wpawgoVkVmcmdntL2GAyHAOnRhIPNBp/PvsLXIaO8SJIafmJUQvWQiCXAZZj28+PSBMn+v6Knw==";

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target)
}

fn write_seed(target: &str, name: &str, input: &[u8]) {
    let dir = corpus_dir(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), input).unwrap();
}

/// `mode` byte followed by `payload`.
fn moded(mode: u8, payload: &[u8]) -> Vec<u8> {
    let mut input = vec![mode];
    input.extend_from_slice(payload);
    input
}

// ssh_known_hosts

fn hashed_field(salt: &[u8; 20], lookup: &str) -> String {
    let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(salt).unwrap();
    mac.update(lookup.as_bytes());
    format!(
        "|1|{}|{}",
        Base64::encode_string(salt),
        Base64::encode_string(&mac.finalize().into_bytes())
    )
}

fn write_known_hosts_seeds() {
    let target = "ssh_known_hosts";
    let file = |name: &str, text: &str| write_seed(target, name, &moded(0, text.as_bytes()));
    let ed = SEED_KEY_LINE;
    let rsa = RSA_KEY_LINE;

    file("plain_ed25519", &format!("example.com {ed}\n"));
    file(
        "plain_rsa",
        &format!("example.com,10.0.0.1 {rsa} comment\n"),
    );
    file(
        "ports_and_ipv6",
        &format!("[example.com]:2222 {ed}\n[::1]:2200 {rsa}\n::1 {ed}\n"),
    );
    file(
        "wildcards_and_negation",
        &format!("*.example.com,!bad.example.com {ed}\nh?st,a*b*c {rsa}\n*,!* {ed}\n"),
    );
    file(
        "markers",
        &format!(
            "@cert-authority *.example.com {ed}\n@revoked old.example.com {rsa}\n@bogus host {ed}\n"
        ),
    );
    file(
        "hashed",
        &format!("{} {ed}\n", hashed_field(&[7; 20], "example.com")),
    );
    file(
        "hashed_port",
        &format!("{} {rsa}\n", hashed_field(&[9; 20], "[example.com]:2222")),
    );
    file(
        "comments_blank_crlf",
        &format!("# a comment\r\n\r\n  example.com\t{ed}\r\n\t\r\n#trailing"),
    );
    file(
        "malformed_lines",
        "@bogus host ssh-ed25519 AAAA\n|1|short|AAAA ssh-ed25519 AAAA\nonlyhost\nhost ssh-ed25519\n\
         host ssh-ed25519 !!!not-base64!!!\nhost ssh-rsa AAAAB3NzaC1yc2E\n,, ssh-ed25519 AAAA\n!\n",
    );
    file(
        "key_type_mismatch",
        &format!(
            "host ssh-rsa {}\nhost ssh-ed25519 {}\n",
            ed.split(' ').nth(1).unwrap(),
            rsa.split(' ').nth(1).unwrap()
        ),
    );
    file("not_utf8", "host ssh-ed25519 AAAA\n\u{0}\n");
    write_seed(
        target,
        "invalid_utf8_line",
        &moded(0, b"\xff\xfe host key\nok.example.com ssh-ed25519\n"),
    );
    let many = (0..200)
        .map(|i| format!("h{i}.example.com"))
        .collect::<Vec<_>>()
        .join(",");
    file("many_patterns", &format!("{many} {ed}\n"));
    let long = "a".repeat(1100);
    file("long_pattern", &format!("{long} {ed}\n"));
    file("long_line", &format!("{} {ed}\n", "x".repeat(70_000)));
    file(
        "glob_backtracking",
        &format!("{} {ed}\n", format!("{}b", "a*".repeat(60))),
    );

    // Mode 1 / 2: 2 bytes port, host name.
    let name = |name: &str, mode: u8, port: u16, host: &str| {
        let mut payload = port.to_be_bytes().to_vec();
        payload.extend_from_slice(host.as_bytes());
        write_seed(target, name, &moded(mode, &payload));
    };
    name("write_default_port", 1, 22, "Example.COM");
    name("write_custom_port", 1, 2222, "example.com");
    name("write_ipv6", 1, 22, "::1");
    name("write_injection_attempt", 1, 22, "a b");
    name("write_wildcard_attempt", 1, 22, "*.example.com");
    name("hash_default_port", 2, 22, "example.com");
    name("hash_custom_port", 2, 65535, "host");
}

// ssh_proxy

fn write_proxy_seeds() {
    let target = "ssh_proxy";
    let seed =
        |name: &str, mode: u8, payload: &[u8]| write_seed(target, name, &moded(mode, payload));

    seed("http_ok", 0, b"HTTP/1.1 200 Connection established\r\n\r\n");
    seed(
        "http_ok_bare_lf",
        0,
        b"HTTP/1.0 200 OK\n\nSSH-2.0-OpenSSH_9.9\r\n",
    );
    seed(
        "http_ok_with_ssh_banner",
        0,
        b"HTTP/1.1 200 OK\r\nVia: 1.1 proxy\r\n\r\nSSH-2.0-x\r\n",
    );
    seed(
        "http_407",
        0,
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nProxy-Authenticate: NTLM\r\n\r\n",
    );
    seed("http_incomplete", 0, b"HTTP/1.1 200 OK\r\nVia: x\r\n");
    seed("http_partial_prefix", 0, b"HTT");
    seed("http_not_http", 0, b"SSH-2.0-OpenSSH\r\n\r\n");
    seed("http_status_range", 0, b"HTTP/1.1 600 X\r\n\r\n");
    seed(
        "http_reason_control",
        0,
        b"HTTP/1.1 502 Bad\x1b[2J Gateway\r\n\r\n",
    );
    seed("http_bare_cr", 0, b"HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n");
    seed("http_folded", 0, b"HTTP/1.1 200 OK\r\nA: b\r\n c\r\n\r\n");
    seed(
        "http_bad_header_name",
        0,
        b"HTTP/1.1 200 OK\r\nA B: c\r\n\r\n",
    );
    let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
    for i in 0..70 {
        many.extend_from_slice(format!("H{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    seed("http_many_headers", 0, &many);
    let mut big = b"HTTP/1.1 200 OK\r\n".to_vec();
    big.extend_from_slice(&vec![b'a'; 9000]);
    seed("http_oversized_head", 0, &big);
    seed(
        "http_long_reason",
        0,
        &[
            b"HTTP/1.1 500 ".to_vec(),
            vec![b'r'; 300],
            b"\r\n\r\n".to_vec(),
        ]
        .concat(),
    );

    seed("socks5_method_none", 1, &[0, 5, 0]);
    seed("socks5_method_userpass", 1, &[1, 5, 2]);
    seed("socks5_method_none_acceptable", 1, &[1, 5, 0xFF]);
    seed("socks5_method_unoffered", 1, &[0, 5, 2]);
    seed("socks5_method_wrong_version", 1, &[0, 4, 0]);
    seed("socks5_auth_ok", 2, &[1, 0]);
    seed("socks5_auth_rejected", 2, &[1, 1]);
    seed("socks5_auth_wrong_version", 2, &[5, 0]);
    seed(
        "socks5_reply_ipv4",
        3,
        &[5, 0, 0, 1, 127, 0, 0, 1, 0x1F, 0x90],
    );
    seed(
        "socks5_reply_ipv6",
        3,
        &[&[5, 0, 0, 4][..], &[0; 15], &[1, 0, 22]].concat(),
    );
    seed(
        "socks5_reply_domain",
        3,
        &[&[5, 0, 0, 3, 4][..], b"host", &[0, 80]].concat(),
    );
    seed("socks5_reply_empty_domain", 3, &[5, 0, 0, 3, 0, 0, 0]);
    seed(
        "socks5_reply_max_domain",
        3,
        &[&[5, 0, 0, 3, 255][..], &[b'a'; 255], &[0, 80]].concat(),
    );
    seed(
        "socks5_reply_domain_control",
        3,
        &[&[5, 0, 0, 3, 3][..], b"a\x1bb", &[0, 80]].concat(),
    );
    seed("socks5_reply_refused", 3, &[5, 5]);
    seed("socks5_reply_unknown_atyp", 3, &[5, 0, 0, 9, 1]);
    seed("socks5_reply_short", 3, &[5, 0, 0]);
    seed(
        "socks5_reply_trailing",
        3,
        &[5, 0, 0, 1, 1, 2, 3, 4, 0, 80, 0xAA, 0xBB],
    );
    seed("socks4_granted", 4, &[0, 90, 0, 80, 1, 2, 3, 4]);
    seed("socks4_rejected", 4, &[0, 91, 0, 80, 1, 2, 3, 4]);
    seed("socks4_identd", 4, &[0, 92, 0, 80, 1, 2, 3, 4]);
    seed("socks4_wrong_version", 4, &[4, 90, 0, 80, 1, 2, 3, 4]);
    seed("socks4_short", 4, &[0, 90]);
    seed("socks4_long", 4, &[0, 90, 0, 80, 1, 2, 3, 4, 5]);

    // 5/6/7: [flag] port host [NUL user]
    let target_input = |flag: Option<u8>, port: u16, host: &str, tail: &[u8]| {
        let mut payload = flag.map(|f| vec![f]).unwrap_or_default();
        payload.extend_from_slice(&port.to_be_bytes());
        payload.extend_from_slice(host.as_bytes());
        payload.extend_from_slice(tail);
        payload
    };
    seed(
        "http_request_name",
        5,
        &target_input(Some(0), 22, "example.com", b""),
    );
    seed(
        "http_request_ipv4_creds",
        5,
        &target_input(Some(1), 22, "10.0.0.1", b""),
    );
    seed(
        "http_request_ipv6",
        5,
        &target_input(Some(0), 2222, "::1", b""),
    );
    seed(
        "http_request_bracketed_ipv6",
        5,
        &target_input(Some(0), 22, "[fe80::1]", b""),
    );
    seed(
        "http_request_colon_user",
        5,
        &target_input(Some(2), 22, "example.com", b""),
    );
    seed(
        "http_request_injection",
        5,
        &target_input(Some(0), 22, "a.com\r\nX: y", b""),
    );
    seed(
        "http_request_port_zero",
        5,
        &target_input(Some(0), 0, "example.com", b""),
    );
    seed(
        "http_request_long_creds",
        5,
        &target_input(Some(3), 22, "example.com", b""),
    );
    seed(
        "socks5_request_name",
        6,
        &target_input(None, 22, "example.com", b""),
    );
    seed(
        "socks5_request_ipv4",
        6,
        &target_input(None, 22, "192.168.1.1", b""),
    );
    seed(
        "socks5_request_ipv6",
        6,
        &target_input(None, 22, "::1", b""),
    );
    seed(
        "socks5_request_long_name",
        6,
        &target_input(None, 22, &"a".repeat(256), b""),
    );
    seed(
        "socks5_request_max_name",
        6,
        &target_input(None, 22, &"a".repeat(255), b""),
    );
    seed(
        "socks4_request_ipv4",
        7,
        &target_input(Some(0), 22, "10.0.0.1", b"\0user"),
    );
    seed(
        "socks4a_request_name",
        7,
        &target_input(Some(1), 22, "example.com", b"\0user"),
    );
    seed(
        "socks4_request_name_refused",
        7,
        &target_input(Some(0), 22, "example.com", b"\0"),
    );
    seed(
        "socks4a_request_empty_user",
        7,
        &target_input(Some(1), 22, "example.com", b""),
    );
    seed(
        "socks4_request_ipv6_refused",
        7,
        &target_input(Some(1), 22, "::1", b"\0u"),
    );
    seed(
        "socks4_request_zero_net",
        7,
        &target_input(Some(0), 22, "0.0.0.5", b"\0u"),
    );
}

// ssh_socks

fn write_socks_seeds() {
    let target = "ssh_socks";
    // Stage selector: 0 greeting, 1 username/password, 2 request.
    let seed =
        |name: &str, stage: u8, payload: &[u8]| write_seed(target, name, &moded(stage, payload));
    seed("greeting_no_auth", 0, &[5, 1, 0]);
    seed("greeting_both", 0, &[5, 2, 0, 2]);
    seed("greeting_none_acceptable", 0, &[5, 1, 0xFF]);
    seed("greeting_no_methods", 0, &[5, 0]);
    seed("greeting_socks4", 0, &[4, 1, 0]);
    seed("greeting_short", 0, &[5, 3, 0]);
    seed(
        "greeting_255_methods",
        0,
        &[&[5, 255][..], &[2; 255]].concat(),
    );
    seed(
        "userpass_ok",
        1,
        &[&[1, 4][..], b"user", &[4], b"pass"].concat(),
    );
    seed("userpass_empty_user", 1, &[1, 0, 1, b'x']);
    seed("userpass_empty_password", 1, &[1, 1, b'u', 0]);
    seed("userpass_wrong_version", 1, &[5, 1, b'u', 1, b'p']);
    seed(
        "userpass_max",
        1,
        &[&[1, 255][..], &[b'u'; 255], &[255], &[b'p'; 255]].concat(),
    );
    seed("userpass_short", 1, &[1, 10, b'u']);
    seed(
        "request_domain",
        2,
        &[&[5, 1, 0, 3, 11][..], b"example.com", &[0, 80]].concat(),
    );
    seed("request_ipv4", 2, &[5, 1, 0, 1, 127, 0, 0, 1, 0x1F, 0x90]);
    seed(
        "request_ipv6",
        2,
        &[&[5, 1, 0, 4][..], &[0; 15], &[1, 0, 22]].concat(),
    );
    seed("request_port_zero", 2, &[5, 1, 0, 1, 1, 2, 3, 4, 0, 0]);
    seed("request_bind", 2, &[5, 2, 0, 1, 1, 2, 3, 4, 0, 80]);
    seed("request_udp", 2, &[5, 3, 0, 1, 1, 2, 3, 4, 0, 80]);
    seed("request_reserved", 2, &[5, 1, 7, 1, 1, 2, 3, 4, 0, 80]);
    seed("request_unknown_atyp", 2, &[5, 1, 0, 9, 1, 2]);
    seed("request_empty_domain", 2, &[5, 1, 0, 3, 0, 0, 80]);
    seed(
        "request_control_domain",
        2,
        &[&[5, 1, 0, 3, 3][..], b"a\nb", &[0, 80]].concat(),
    );
    seed(
        "request_space_domain",
        2,
        &[&[5, 1, 0, 3, 3][..], b"a b", &[0, 80]].concat(),
    );
    seed(
        "request_non_utf8_domain",
        2,
        &[&[5, 1, 0, 3, 2][..], &[0xFF, 0xFE], &[0, 80]].concat(),
    );
    seed(
        "request_max_domain",
        2,
        &[&[5, 1, 0, 3, 255][..], &[b'a'; 255], &[0, 80]].concat(),
    );
    seed(
        "request_trailing_tunnel_bytes",
        2,
        &[&[5, 1, 0, 1, 1, 2, 3, 4, 0, 80][..], b"SSH-2.0-x\r\n"].concat(),
    );
    seed("request_short", 2, &[5, 1, 0, 3]);
}

// ssh_x11

fn setup_request(order: u8, name: &[u8], data: &[u8]) -> Vec<u8> {
    let u16 = |value: u16| {
        if order == b'B' {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        }
    };
    let mut out = vec![order, 0];
    out.extend_from_slice(&u16(11));
    out.extend_from_slice(&u16(0));
    out.extend_from_slice(&u16(u16::try_from(name.len()).unwrap()));
    out.extend_from_slice(&u16(u16::try_from(data.len()).unwrap()));
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(name);
    out.resize(out.len() + (4 - name.len() % 4) % 4, 0);
    out.extend_from_slice(data);
    out.resize(out.len() + (4 - data.len() % 4) % 4, 0);
    out
}

fn xauth_record(family: u16, address: &[u8], number: &[u8], name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = family.to_be_bytes().to_vec();
    for field in [address, number, name, data] {
        out.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn write_x11_seeds() {
    let target = "ssh_x11";
    let seed =
        |name: &str, mode: u8, payload: &[u8]| write_seed(target, name, &moded(mode, payload));
    let cookie = [0xA5; 16];
    let mit = b"MIT-MAGIC-COOKIE-1";

    seed("setup_little_endian", 0, &setup_request(b'l', mit, &cookie));
    seed("setup_big_endian", 0, &setup_request(b'B', mit, &cookie));
    seed("setup_no_auth", 0, &setup_request(b'l', b"", b""));
    seed(
        "setup_odd_lengths",
        0,
        &setup_request(b'l', b"ABC", b"12345"),
    );
    seed(
        "setup_trailing_requests",
        0,
        &[setup_request(b'l', mit, &cookie), vec![0x62; 40]].concat(),
    );
    seed(
        "setup_unknown_byte_order",
        0,
        &setup_request(b'X', mit, &cookie),
    );
    seed(
        "setup_name_too_long",
        0,
        &setup_request(b'l', &[b'n'; 65], &cookie),
    );
    seed(
        "setup_data_too_long",
        0,
        &setup_request(b'l', mit, &[1; 257]),
    );
    seed(
        "setup_max_fields",
        0,
        &setup_request(b'B', &[b'n'; 64], &[1; 256]),
    );
    seed(
        "setup_truncated",
        0,
        &setup_request(b'l', mit, &cookie)[..20],
    );
    seed(
        "setup_header_only",
        0,
        &setup_request(b'l', mit, &cookie)[..12],
    );
    seed("setup_one_byte", 0, b"l");

    let mut file = Vec::new();
    file.extend(xauth_record(256, b"myhost", b"0", mit, &cookie));
    file.extend(xauth_record(65535, b"", b"", mit, &[0x11; 16]));
    file.extend(xauth_record(
        0,
        &[127, 0, 0, 1],
        b"10",
        b"XDM-AUTHORIZATION-1",
        &[2; 8],
    ));
    file.extend(xauth_record(256, b"myhost", b"1", mit, &[]));
    seed("xauthority_mixed", 1, &file);
    seed("xauthority_truncated", 1, &file[..file.len() - 5]);
    seed(
        "xauthority_oversized_field",
        1,
        &xauth_record(256, &[b'h'; 255], &[b'1'; 17], mit, &cookie),
    );
    seed("xauthority_empty", 1, b"");
    seed("xauthority_garbage", 1, &[0xFF; 40]);

    let display = |name: &str, flag: u8, value: &str| {
        let mut payload = vec![flag];
        payload.extend_from_slice(value.as_bytes());
        write_seed(target, name, &moded(2, &payload));
    };
    display("display_local_unix", 1, ":0");
    display("display_local_screen", 1, ":10.1");
    display("display_local_tcp", 0, ":0");
    display("display_unix_prefix", 1, "unix:3");
    display("display_host", 1, "remote.example.com:2.0");
    display("display_ipv6", 1, "[::1]:0");
    display("display_tcp", 0, "tcp:127.0.0.1:6000");
    display("display_tcp_ipv6", 0, "tcp:[::1]:6001");
    display("display_tcp_port_zero", 0, "tcp:host:0");
    display("display_traversal_host", 1, "../../etc:0");
    display("display_huge_number", 1, ":4294967295");
    display("display_control", 1, "host\x1b[2J:0");
    display("display_empty", 1, "");
    display("display_double_dot", 1, ":0..1");

    seed("cookies_equal", 3, &[4, 1, 2, 3, 4, 1, 2, 3, 4]);
    seed("cookies_differ", 3, &[4, 1, 2, 3, 4, 1, 2, 3, 5]);
    seed("cookies_length_differs", 3, &[3, 1, 2, 3, 1, 2]);
}

// transfer_names

fn write_transfer_names_seeds() {
    let target = "transfer_names";
    let seed = |name: &str, input: &str| write_seed(target, name, input.as_bytes());
    seed("plain", "report.txt");
    seed("dot", ".");
    seed("dot_dot", "..");
    seed("dots_and_spaces", ".. ");
    seed("three_dots", "...");
    seed("empty", "");
    seed("slash", "a/b");
    seed("backslash", "a\\b");
    seed("absolute", "/etc/passwd");
    seed("traversal", "../../etc/passwd");
    seed("relative_dirs", "dir/sub/file.txt");
    seed("trailing_slash", "dir/");
    seed("empty_component", "a//b");
    seed("drive_letter", "C:evil");
    seed("drive_path", "C:\\Windows\\x");
    seed("device_con", "CON");
    seed("device_lower_ext", "nul.txt");
    seed("device_trailing_space", "COM1 ");
    seed("device_superscript", "LPT\u{b9}");
    seed("device_conin", "CONIN$");
    seed("not_a_device", "COM10");
    seed("reserved_chars", "a<b>c:d\"e|f?g*h");
    seed("trailing_dot", "name.");
    seed("trailing_space", "name ");
    seed("control", "a\u{1b}[2Jb\nc\u{0}d");
    seed("bidi_override", "cod\u{202e}fdp.exe");
    seed("bidi_isolate", "a\u{2066}b\u{2069}");
    seed(
        "unicode",
        "\u{4e2d}\u{6587} e\u{301} \u{1f468}\u{200d}\u{1f469}",
    );
    seed("max_length", &"a".repeat(255));
    seed("too_long", &"a".repeat(256));
    seed("long_multibyte", &"\u{e9}".repeat(128));
    seed("deep", &vec!["d"; 64].join("/"));
    seed("too_deep", &vec!["d"; 65].join("/"));
    seed("part_suffix", "file.txt.transitus-part");
    seed("unc", "\\\\server\\share");
    seed("colon_stream", "file.txt:stream");
    write_seed(target, "invalid_utf8", b"a\xff\xfeb/..");
}

// telnet_session

fn write_telnet_seeds() {
    let target = "telnet_session";
    const IAC: u8 = 255;
    const SE: u8 = 240;
    const SB: u8 = 250;
    const WILL: u8 = 251;
    const WONT: u8 = 252;
    const DO: u8 = 253;
    const DONT: u8 = 254;
    // The first 8 bytes double as chunk selectors, so seeds start with an 8 byte lead.
    let seed = |name: &str, lead: [u8; 8], stream: &[u8]| {
        write_seed(target, name, &[&lead[..], stream].concat());
    };
    let plain = [0; 8];
    seed("plain_text", plain, b"login: ");
    seed("will_echo", [1; 8], &[b'p', IAC, WILL, 1, b'w', b'd']);
    seed(
        "do_ttype_then_send",
        [3; 8],
        &[IAC, DO, 24, IAC, SB, 24, 1, IAC, SE],
    );
    seed(
        "naws",
        [0; 8],
        &[IAC, DO, 31, IAC, SB, 31, 0, 80, 0, 24, IAC, SE],
    );
    seed(
        "binary_and_sga",
        [2; 8],
        &[IAC, DO, 0, IAC, WILL, 0, IAC, DO, 3, IAC, WILL, 3],
    );
    seed("escaped_iac", [5; 8], &[b'a', IAC, IAC, b'b']);
    seed(
        "refusals",
        [0; 8],
        &[IAC, WONT, 1, IAC, DONT, 24, IAC, DO, 200, IAC, WILL, 201],
    );
    seed(
        "negotiation_loop",
        [1; 8],
        &[IAC, WILL, 1, IAC, WONT, 1, IAC, WILL, 1, IAC, WONT, 1],
    );
    seed("truncated_iac", [7; 8], &[b'x', IAC]);
    seed("truncated_option", [7; 8], &[b'x', IAC, DO]);
    seed("unterminated_sb", [0; 8], &[IAC, SB, 24, 1, b'a', b'b']);
    seed("sb_embedded_iac", [4; 8], &[IAC, SB, 24, IAC, IAC, IAC, SE]);
    seed("sb_bad_end", [4; 8], &[IAC, SB, 24, 1, IAC, 7, b'x']);
    seed(
        "bare_commands",
        [6; 8],
        &[IAC, 241, IAC, 247, IAC, 249, IAC, 0, b'z'],
    );
    let mut long_sb = vec![IAC, SB, 24, 0];
    long_sb.extend_from_slice(&[b'a'; 600]);
    long_sb.extend_from_slice(&[IAC, SE]);
    seed("oversized_sb", [0; 8], &long_sb);
    let storm: Vec<u8> = (0..120).flat_map(|i| [IAC, DO, i as u8]).collect();
    seed("do_storm", [3; 8], &storm);
    seed("cr_nul_cr_lf", [0; 8], b"a\r\0b\r\nc\r");
}

// rdp_smartcard_decode

/// NDR body builder, as in `smartcard/decode.rs` tests.
struct Body(Vec<u8>);

impl Body {
    fn u32(mut self, value: u32) -> Self {
        self.0.extend_from_slice(&value.to_le_bytes());
        self
    }

    /// A wide name the way xrdp writes it (counted with two NULs).
    fn xrdp_name(mut self, name: &str) -> Self {
        let chars = u32::try_from(name.len()).unwrap() + 2;
        self = self.u32(chars).u32(0).u32(chars);
        for unit in name.encode_utf16().chain([0, 0]) {
            self.0.extend_from_slice(&unit.to_le_bytes());
        }
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
        self
    }

    /// An ANSI name, counted with one NUL (Windows style).
    fn ansi_name(mut self, name: &str) -> Self {
        let chars = u32::try_from(name.len()).unwrap() + 1;
        self = self.u32(chars).u32(0).u32(chars);
        self.0.extend_from_slice(name.as_bytes());
        self.0.push(0);
        while !self.0.len().is_multiple_of(4) {
            self.0.push(0);
        }
        self
    }
}

fn connect_body(name: impl FnOnce(Body) -> Body) -> Vec<u8> {
    name(
        Body(Vec::new())
            .u32(0x0002_0000)
            .u32(4)
            .u32(0x0002_0004)
            .u32(2)
            .u32(3),
    )
    .u32(4)
    .u32(9)
    .u32(0)
    .0
}

fn status_change_body(readers: &[(u32, &str)]) -> Vec<u8> {
    let mut body = Body(Vec::new())
        .u32(4)
        .u32(0x0002_0000)
        .u32(u32::MAX)
        .u32(u32::try_from(readers.len()).unwrap())
        .u32(0x0002_0004)
        .u32(4)
        .u32(9)
        .u32(u32::try_from(readers.len()).unwrap());
    for (i, (current, _)) in readers.iter().enumerate() {
        body = body
            .u32(0x0002_0008 + 4 * u32::try_from(i).unwrap())
            .u32(*current)
            .u32(0)
            .u32(0);
        body.0.extend_from_slice(&[0; 36]);
    }
    for (_, name) in readers {
        body = body.xrdp_name(name);
    }
    body.0
}

fn write_rdp_smartcard_seeds() {
    let target = "rdp_smartcard_decode";
    const READER: &str = "Virtual PCD 00 00";
    // Mode byte: bit 0 clear = wrapped body, bits 1-3 select IOCTL and device.
    let (connect_a, connect_w, status_a, status_w, transmit, drive_connect) = (0, 2, 4, 6, 8, 10);
    let wrapped = |name: &str, mode: u8, body: &[u8]| write_seed(target, name, &moded(mode, body));

    wrapped(
        "connect_w_xrdp",
        connect_w,
        &connect_body(|b| b.xrdp_name(READER)),
    );
    wrapped(
        "connect_w_odd_name",
        connect_w,
        &connect_body(|b| b.xrdp_name("odd")),
    );
    wrapped(
        "connect_a_windows",
        connect_a,
        &connect_body(|b| b.ansi_name(READER)),
    );
    wrapped(
        "connect_no_reader",
        connect_w,
        &Body(Vec::new())
            .u32(0)
            .u32(0x0002_0000)
            .u32(4)
            .u32(0x0002_0004)
            .u32(2)
            .u32(3)
            .u32(4)
            .u32(9)
            .0,
    );
    wrapped(
        "connect_huge_count",
        connect_w,
        &[
            Body(Vec::new())
                .u32(0x0002_0000)
                .u32(4)
                .u32(0x0002_0004)
                .u32(2)
                .u32(3)
                .u32(u32::MAX)
                .u32(0)
                .u32(u32::MAX)
                .0,
            vec![0x41; 64],
        ]
        .concat(),
    );
    wrapped(
        "connect_truncated",
        connect_w,
        &connect_body(|b| b.xrdp_name(READER))[..30],
    );
    wrapped(
        "status_w_two_readers",
        status_w,
        &status_change_body(&[(0x20, READER), (0x10, r"\\?PnP?\Notification")]),
    );
    wrapped(
        "status_a_one_reader",
        status_a,
        &status_change_body(&[(0x20, READER)]),
    );
    wrapped(
        "status_sixteen_readers",
        status_w,
        &status_change_body(&(0..16).map(|i| (i, "r")).collect::<Vec<_>>()),
    );
    wrapped(
        "status_seventeen_readers",
        status_w,
        &status_change_body(&(0..17).map(|i| (i, "r")).collect::<Vec<_>>()),
    );
    wrapped(
        "status_many_count_only",
        status_w,
        &Body(Vec::new())
            .u32(4)
            .u32(0x0002_0000)
            .u32(0)
            .u32(u32::MAX)
            .u32(0x0002_0004)
            .u32(4)
            .u32(9)
            .0,
    );
    wrapped("status_zero_readers", status_w, &status_change_body(&[]));
    wrapped("status_count_mismatch", status_w, &{
        let mut body = status_change_body(&[(1, "a")]);
        body[28..32].copy_from_slice(&5u32.to_le_bytes());
        body
    });
    wrapped("status_empty", status_w, b"");
    wrapped(
        "transmit_unclaimed",
        transmit,
        &connect_body(|b| b.xrdp_name(READER)),
    );
    wrapped(
        "drive_device_unclaimed",
        drive_connect,
        &connect_body(|b| b.xrdp_name(READER)),
    );

    // Raw mode: the whole payload, as an unwrapped input.
    let raw = |name: &str, payload: &[u8]| write_seed(target, name, &moded(1, payload));
    raw(
        "raw_connect_w",
        &wrap(
            0x0009_00B0,
            rdp_smartcard::SMARTCARD_DEVICE_ID,
            &connect_body(|b| b.xrdp_name(READER)),
        ),
    );
    raw(
        "raw_status_w",
        &wrap(
            0x0009_00A4,
            rdp_smartcard::SMARTCARD_DEVICE_ID,
            &status_change_body(&[(1, READER)]),
        ),
    );
    raw(
        "raw_header_only",
        &wrap(0x0009_00B0, rdp_smartcard::SMARTCARD_DEVICE_ID, b"")[..56],
    );
    raw("raw_empty", b"");
    raw("raw_garbage", &[0xFF; 80]);
}

// rdp_webauthn_decode

fn write_rdp_webauthn_seeds() {
    for (name, seed) in rdp_webauthn::seeds() {
        write_seed("rdp_webauthn_decode", name, &seed);
    }
}

// ftp_listing

fn write_ftp_listing_seeds() {
    let target = "ftp_listing";
    // Header byte: mode in bits 0-1 (0 MLSD, 1 LIST, 2 replies, 3 MLST), chunk selector in 2-4.
    let seed = |name: &str, mode: u8, chunk: u8, lines: &[&str]| {
        let text = lines.join("\r\n");
        write_seed(target, name, &moded(mode | (chunk << 2), text.as_bytes()));
    };
    seed(
        "mlsd",
        0,
        0,
        &[
            "type=cdir; /srv",
            "type=pdir; ..",
            "type=file;size=1234;modify=20261013120000;UNIX.mode=0644; a b.txt",
            "type=dir;modify=20261013120000; sub",
            "type=OS.unix=slink:/etc;size=4; etc",
            "",
        ],
    );
    seed(
        "mlsd_hostile_names",
        0,
        1,
        &[
            "type=file; ../escape",
            "type=file; a/b",
            "type=file; .",
            "type=file;",
            "size=x;type=file; keep",
            "type=file; no line end",
        ],
    );
    seed(
        "list_unix",
        1,
        3,
        &[
            "total 12",
            "-rw-r--r--   1 ftp  ftp      1234 Jan 02 10:30 a  b.txt",
            "drwxr-sr-t 2 0 0 4096 Dec 31 23:59 later",
            "lrwxrwxrwx 1 u g 7 Mar  3  2020 here -> there",
            "-rwsr-Sr-x 1 owner 5 Oct 13 11:00 x",
            "",
        ],
    );
    seed(
        "list_dos",
        1,
        4,
        &[
            "01-16-20  09:41PM       <DIR>          My Folder",
            "12-01-1999  12:05AM  77 old.txt",
            "01-16-20  13:41PM  <DIR>  x",
            "",
        ],
    );
    seed(
        "list_hostile",
        1,
        0,
        &[
            "drwxr-xr-x 2 u g 4096 Jan 1 10:00 ..",
            "-rw-r--r-- 1 u g 1 Foo 1 10:00 x",
            "?rw-r--r-- 1 u g 1 Jan 1 10:00 x",
            "-rw-r--r-- 1 u g 99999999999999999999999 Jan 1 10:00 big",
            "",
        ],
    );
    seed(
        "replies",
        2,
        2,
        &[
            "220 Welcome",
            "211-Features:",
            " MLST type*;size*;",
            " EPSV",
            "211 End",
            "229 Entering Extended Passive Mode (|||6446|)",
            "227 Entering Passive Mode (192,168,1,2,195,80).",
            "257 \"/x\"\"y\" created",
            "213 1234",
            "230-Hello",
            "200 not the end",
            "230 Done",
            "",
        ],
    );
    seed(
        "replies_hostile",
        2,
        5,
        &[
            "229 (|||0|)",
            "227 (256,2,3,4,5,6)",
            "257 \"unterminated",
            "550 bad\u{1b}[2Jname",
            "600 nope",
            "",
        ],
    );
    seed(
        "mlst",
        3,
        0,
        &[
            " type=file;size=3; /srv/data/a.txt",
            " type=dir; /",
            " type=cdir; /srv",
            " type=dir; /srv/",
            "20000229235960.123",
            "00010101000000",
            "",
        ],
    );
    let mut long = moded(2, b"220 ok\r\n");
    long.extend(std::iter::repeat_n(b'a', 8 * 1024 + 1));
    write_seed(target, "reply_line_too_long", &long);
}

// scp_ls

fn write_scp_ls_seeds() {
    let target = "scp_ls";
    // Header byte: the `ls` form in bits 0-1 (0 GNU, 1 BSD escaped, 2 plain, 3 names only).
    let seed = |name: &str, form: u8, lines: &[&str]| {
        write_seed(target, name, &moded(form, lines.join("\n").as_bytes()));
    };
    seed(
        "gnu",
        0,
        &[
            "total 24",
            "drwxr-xr-x. 2 1000 1000 4096 1793859710 sub\\ dir",
            "-rw-r--r--+ 1 1000 1000 12 1793859711 a\\ b.txt",
            "-rwsr-sr-t 1 0 0 7 1 it's",
            "lrwxrwxrwx 1 1000 1000 6 1793859713 link\\ ->\\ x -> target",
            "-rw-r--r-- 1 1000 1000 3 1793859714 \\303\\251t\\303\\251",
            "crw-rw-rw- 1 0 0 1, 3 1793859715 null",
            "-rw-r--r-- 1 1000 1000 1 -5 old",
            "",
        ],
    );
    seed(
        "gnu_hostile",
        0,
        &[
            "-rw-r--r-- 1 0 0 1 1 new\\nline",
            "-rw-r--r-- 1 0 0 1 1 \\033[2Jclear",
            "-rw-r--r-- 1 0 0 1 1 ..",
            "-rw-r--r-- 1 0 0 1 1 a\\057b",
            "-rw-r--r-- 1 0 0 1 1 bad\\escape",
            "-rw-r--r-- 1 0 0 1 1 \\377\\376",
            "-?????????? ? ? ? ? ? broken",
            "lrwxrwxrwx 1 0 0 1 1 a -> b -> c",
            "-rw-r--r-- 1 0 0 99999999999999999999999 1 big",
            "",
        ],
    );
    seed(
        "bsd",
        1,
        &[
            "total 0",
            "-rw-r--r--@ 1 501 20 0 Nov  1 09:30 a b",
            "-rw-r--r--  1 501 20 0 Nov  1 09:30 q\\\"x\\\\y",
            "crw-rw-rw-  1 0 0 0x3000002 Nov  1 09:30 tty",
            "-rw-r--r--  1 0 0 1 Feb 29  2024 leap",
            "",
        ],
    );
    seed(
        "busybox",
        2,
        &[
            "total 8",
            "drwxr-xr-x    2 0        0             40 Nov  5 10:00 dir",
            "-rw-r--r--    1 0        0              5 Jan  1  2020 two  spaces",
            "lrwxrwxrwx    1 0        0              7 Dec 31 23:59 l -> /etc",
            "-rw-------    1 1000     1000           1 Feb 29  2024  lead",
            "-rw-r--r--    1 0        0              1 Jan  1  2020 what?",
            "",
        ],
    );
    seed(
        "plain_split_name",
        2,
        &[
            "-rw-r--r-- 1 0 0 1 Jan  1  2020 before",
            "-rw-r--r-- 1 0 0 1 Jan  1  2020 keep",
            "rest",
            "-rw-r--r-- 1 0 0 1 Feb 30  2020 day",
            "-rw-r--r-- 1 0 0 1 Jan  1 24:00 hour",
            "",
        ],
    );
    seed("names_only", 3, &["dir/", "file", "-x", "what?", "", ""]);
    seed(
        "stat_gnu",
        0,
        &["drwxr-x--- 3 0 0 60 1793859710 /a\\ b/./c"],
    );
    seed("round_trip_name", 0, &["it's a \u{e9} \\ name"]);
    let mut raw = moded(2, b"-rw-r--r-- 1 0 0 1 Jan  1  2020 \x1b[31mred\n");
    raw.extend_from_slice(b"-rw-r--r-- 1 0 0 1 Jan  1  2020 caf\xe9\n");
    write_seed(target, "plain_raw_bytes", &raw);
    let mut long = moded(0, b"-rw-r--r-- 1 0 0 1 1 ");
    long.extend(std::iter::repeat_n(b'a', 24 * 1024));
    long.extend_from_slice(b"\n-rw-r--r-- 1 0 0 1 1 ok\n");
    write_seed(target, "line_too_long", &long);
}

// rfb_cut_text

fn write_cut_text_seeds() {
    let seed = |name: &str, advertised: bool, length: i32, payload: &[u8]| {
        let mut input = vec![u8::from(advertised), 0, 0, 0];
        input.extend_from_slice(&length.to_be_bytes());
        input.extend_from_slice(payload);
        write_seed("rfb_cut_text", name, &input);
    };
    let extended = |name: &str, payload: &[u8]| {
        seed(name, true, -i32::try_from(payload.len()).unwrap(), payload);
    };

    seed("plain", false, 7, b"caf\xe9\r\nx");
    seed("plain_empty", true, 0, b"");
    seed("plain_truncated", true, 9, b"hello");
    seed("plain_too_long", false, i32::MAX, b"");
    seed("extended_not_advertised", false, -4, &[4, 0, 0, 0]);
    seed("extended_longest", true, i32::MIN, b"");
    seed("extended_truncated", true, -9, &[4, 0, 0, 0]);

    let html = ClipboardItem {
        format: ClipboardFormat::Html,
        data: b"<b>x</b>".to_vec(),
    };
    // One byte more than the inflated size a client accepts, with the length in front of it.
    let bomb = ClipboardItem {
        format: ClipboardFormat::Rtf,
        data: vec![0; MAX_EXTENDED_CLIPBOARD_LEN - 3],
    };
    for (name, message) in [
        (
            "caps",
            ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::from_bits(0b101),
                max_sizes: vec![1024, 2048],
            },
        ),
        (
            "request",
            ExtendedClipboardMessage::Request(ClipboardFormats::text()),
        ),
        ("peek", ExtendedClipboardMessage::Peek),
        (
            "notify",
            ExtendedClipboardMessage::Notify(ClipboardFormats::from_bits(0b11)),
        ),
        (
            "provide_text",
            ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text("h\u{e9}llo\nw")]),
        ),
        (
            "provide_two_formats",
            ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text("x"), html]),
        ),
        (
            "provide_zlib_bomb",
            ExtendedClipboardMessage::Provide(vec![bomb]),
        ),
    ] {
        extended(name, &message.to_payload().unwrap());
    }
    extended("no_action", &[0, 0, 0, 0]);
    extended("two_actions", &[0x0c, 0, 0, 0]);
    extended("caps_without_sizes", &[1, 0, 0, 1]);
    extended("caps_of_a_server", &[0x1b, 0, 0, 1, 1, 0x40, 0, 0]);
    let not_zlib = [&[0x10, 0, 0, 1][..], &[0xff; 8]].concat();
    extended("provide_not_zlib", &not_zlib);
}

// script_rpc

fn write_script_rpc_seeds() {
    // The first byte is the exponent of the frame limit.
    let seed = |name: &str, limit: u8, sent: &[u8]| {
        write_seed("script_rpc", name, &moded(limit, sent));
    };

    seed(
        "calls",
        12,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"rpc.authenticate\",\"params\":{\"token\":\"x\"}}\n\
          {\"jsonrpc\":\"2.0\",\"id\":\"a\",\"method\":\"tabs.send_text\",\"params\":{\"tab\":4,\"text\":\"ls\\n\"}}\n\
          {\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"api.version\"}\n",
    );
    seed(
        "notification",
        12,
        b"{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":[1,{\"a\":1}]}\n",
    );
    seed(
        "no_newline",
        12,
        b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"m\"}",
    );
    seed("not_json", 12, b"{not json\n\n \n");
    seed(
        "batch",
        12,
        b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"m\"}]\n",
    );
    seed(
        "wrong_version",
        12,
        b"{\"jsonrpc\":\"1.0\",\"id\":1.5e300,\"method\":\"m\"}\n",
    );
    seed(
        "id_of_another_type",
        12,
        b"{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"m\"}\n{\"jsonrpc\":\"2.0\",\"id\":true}\n",
    );
    seed(
        "method_and_params_of_another_type",
        12,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":3}\n{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"params\":1,\"method\":\"m\"}\n",
    );
    seed(
        "keys_twice",
        12,
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":[],\"method\":\"a\",\"method\":\"b\"}\n",
    );
    seed("nested", 12, &[b"[".repeat(300), b"\n".to_vec()].concat());
    seed(
        "invalid_utf8",
        12,
        b"{\"jsonrpc\":\"2.0\",\"method\":\"\xff\xfe\"}\n",
    );
    seed(
        "frame_at_the_limit",
        3,
        b"12345678\n1234567\n123456789\nrest",
    );
}

// script_manifest

fn write_script_manifest_seeds() {
    let target = "script_manifest";
    // The comment header a script opens with: everything after it is not read.
    let header = |name: &str, language: u8, comment: &str, script: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(script);
        let source = fs::read_to_string(path).unwrap();
        let header: String = source
            .lines()
            .take_while(|line| {
                line.is_empty() || line.starts_with("#!") || line.starts_with(comment)
            })
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(header.contains("transitus:"), "{script} has no block");
        write_seed(target, name, &moded(language, header.as_bytes()));
    };
    header(
        "builtin_lvm_expand",
        2,
        "#",
        "builtin-scripts/linux/01-lvm-expand.py",
    );
    header(
        "builtin_ad_join",
        2,
        "#",
        "builtin-scripts/linux/10-ad-join.py",
    );
    header(
        "builtin_health_report",
        2,
        "#",
        "builtin-scripts/linux/30-health-report.py",
    );
    header(
        "builtin_netbox",
        2,
        "#",
        "builtin-scripts/inventory/inventory_netbox.py",
    );
    header(
        "example_bulk_create",
        0,
        "--",
        "examples/lua/bulk-create-from-csv.lua",
    );
    header(
        "example_ui_secret",
        0,
        "--",
        "examples/lua/ui-secret-sudo.lua",
    );
    header(
        "example_jump_host",
        1,
        "//",
        "examples/js/update-jump-host.js",
    );

    let source = |name: &str, language: u8, text: &str| {
        write_seed(target, name, &moded(language, text.as_bytes()));
    };
    source(
        "every_key",
        0,
        "-- transitus:capabilities\n-- api = [\"sessions:write\", \"credentials:assign\"]\n\
         -- filesystem = [\"C:/data\", \"../x\"]\n-- exec = [\"git\"]\n-- network = [\"[::1]:22\"]\n\
         -- vault = [\"netops-ro\"]\n-- secrets = [\"netbox\"]\nprint(1)\n",
    );
    source(
        "python_with_an_in_process_key",
        2,
        "#!/usr/bin/env python3\n\n# transitus:capabilities\n# exec = [\"git\"]\n",
    );
    source(
        "two_manifests",
        1,
        "// transitus:capabilities\n// api = []\n\n// transitus:capabilities\n",
    );
    source("not_toml", 0, "-- transitus:capabilities\n-- api = [\n");
    source(
        "unknown_scope_and_key",
        1,
        "// transitus:capabilities\n// api = [\"root\"]\n// sudo = true\n",
    );
    source(
        "parameters",
        0,
        "-- transitus:parameters\n-- ask = \"always\"\n-- description = \"d\"\n\
         -- [[parameter]]\n-- name = \"n\"\n-- type = \"integer\"\n-- min = 5\n-- max = 1\n\
         -- default = 3\n-- [[parameter]]\n-- name = \"p\"\n-- type = \"string\"\n\
         -- pattern = \"(a+)+$\"\n-- [[parameter]]\n-- name = \"c\"\n-- type = \"choice\"\n\
         -- choices = [\"a\", \"a\"]\n",
    );
    source(
        "after_code",
        2,
        "import os\n# transitus:capabilities\n# api = 1\n",
    );
}

#[test]
#[ignore = "regenerates the committed seed corpus"]
fn write_protocol_seeds() {
    write_known_hosts_seeds();
    write_proxy_seeds();
    write_socks_seeds();
    write_x11_seeds();
    write_transfer_names_seeds();
    write_telnet_seeds();
    write_rdp_smartcard_seeds();
    write_rdp_webauthn_seeds();
    write_ftp_listing_seeds();
    write_scp_ls_seeds();
    write_cut_text_seeds();
    write_script_rpc_seeds();
    write_script_manifest_seeds();
}

#[test]
#[ignore = "regenerates the committed rfb_cut_text, script_rpc and script_manifest seed corpora"]
fn write_clipboard_and_script_seeds() {
    write_cut_text_seeds();
    write_script_rpc_seeds();
    write_script_manifest_seeds();
}

#[test]
#[ignore = "regenerates the committed ftp_listing seed corpus"]
fn write_ftp_seeds() {
    write_ftp_listing_seeds();
}

#[test]
#[ignore = "regenerates the committed scp_ls seed corpus"]
fn write_scp_ls_seed_corpus() {
    write_scp_ls_seeds();
}

#[test]
#[ignore = "regenerates the committed rdp_webauthn_decode seed corpus"]
fn write_webauthn_seeds() {
    write_rdp_webauthn_seeds();
}

/// Feeds every file in `dir` to `run`.
fn replay(dir: &Path, run: fn(&[u8])) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut files = 0;
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_file() {
            run(&fs::read(&path).unwrap());
            files += 1;
        }
    }
    files
}

#[test]
fn protocol_corpora_replay_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (target, run) in [
        ("ssh_known_hosts", ssh_known_hosts::run as fn(&[u8])),
        ("ssh_proxy", ssh_proxy::run as fn(&[u8])),
        ("ssh_socks", ssh_socks::run as fn(&[u8])),
        ("ssh_x11", ssh_x11::run as fn(&[u8])),
        ("transfer_names", transfer_names::run as fn(&[u8])),
        ("telnet_session", telnet_session::run as fn(&[u8])),
        (
            "rdp_smartcard_decode",
            rdp_smartcard_decode::run as fn(&[u8]),
        ),
        ("rdp_webauthn_decode", rdp_webauthn::run as fn(&[u8])),
        ("import_native", import_native::run as fn(&[u8])),
        ("import_securecrt", import_securecrt::run as fn(&[u8])),
        (
            "import_securecrt_xml",
            import_securecrt_xml::run as fn(&[u8]),
        ),
        ("import_putty", import_putty::run as fn(&[u8])),
        ("import_remmina", import_remmina::run as fn(&[u8])),
        ("import_ssh_config", import_ssh_config::run as fn(&[u8])),
        ("ftp_listing", ftp_listing::run as fn(&[u8])),
        ("scp_ls", scp_ls::run as fn(&[u8])),
        ("rfb_cut_text", rfb_cut_text::run as fn(&[u8])),
        ("script_rpc", script_rpc::run as fn(&[u8])),
        ("script_manifest", script_manifest::run as fn(&[u8])),
    ] {
        let seeds = replay(&root.join("corpus").join(target), run);
        assert!(seeds > 0, "no seeds found for {target}");
        replay(&root.join("regressions").join(target), run);
    }
}

/// The two constants `rdp_smartcard` copies from transitus-rdp still have those values.
#[test]
fn constants_match_transitus_rdp() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/transitus-rdp/src/channels/smartcard.rs");
    let source = fs::read_to_string(source).unwrap();
    assert!(
        source.contains(&format!(
            "pub const SMARTCARD_DEVICE_ID: u32 = {};",
            rdp_smartcard::SMARTCARD_DEVICE_ID
        )),
        "SMARTCARD_DEVICE_ID changed in transitus-rdp"
    );
    assert!(
        source.contains(&format!(
            "pub const MAX_READER_STATES: usize = {};",
            rdp_smartcard::MAX_READER_STATES
        )),
        "MAX_READER_STATES changed in transitus-rdp"
    );
}

/// The seed keys are what the harnesses rely on to reach the key parser.
#[test]
fn seed_keys_parse() {
    for line in [SEED_KEY_LINE, RSA_KEY_LINE] {
        let file = crate::known_hosts::parse_known_hosts(format!("h {line}\n").as_bytes());
        assert_eq!(file.entries().len(), 1, "{:?}", file.issues());
    }
}
