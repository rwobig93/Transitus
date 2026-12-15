//! `SecurityNegotiator` end to end against in-process mock servers: Tight (with its
//! `ServerInit` extension), RA2 with key pinning, downgrade and abort paths.
//!
//! The RA2 mock server is built from the layout documented in `src/security/ra2.rs`, which
//! comes from rfbproto's community description and TigerVNC - not from RealVNC. Its
//! correctness therefore depends on unverified third-party sources.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Pkcs1v15Encrypt, PrivateKey as RsaPrivateKey};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use transitus_rfb::error::{LeftOut, LeftOutBecause};
use transitus_rfb::security::{
    BoxFuture, Capability, Confidentiality, Credentials, Fingerprint, IdentityKind,
    IdentityPrompter, MemoryPinStore, NegotiatedSecurity, PinStore, PresentedIdentity, Ra2Stream,
    Ra2Variant, SecureStream, SecurityNegotiator, SecurityRegistry, ServerTrust, TightAuth,
    TrustDecision, UntrustedReason, UnverifiedLogin, WireKey, vnc_auth_response,
};
use transitus_rfb::{RfbClient, RfbError};

fn cap(capability: Capability) -> Vec<u8> {
    [
        &capability.code.to_be_bytes()[..],
        &capability.vendor,
        &capability.signature,
    ]
    .concat()
}

#[tokio::test]
async fn tight_negotiates_vnc_auth_and_the_client_skips_the_server_init_extension() {
    let (client, mut server) = tokio::io::duplex(1 << 16);
    let challenge = [0x44u8; 16];
    let server = tokio::spawn(async move {
        // Tight only: the negotiator must pick it and drive the capability exchange.
        assert_eq!(serve_version_and_types(&mut server, &[16]).await, 16);
        server.write_u32(1).await.unwrap();
        server.write_all(&cap(Capability::NO_TUNNEL)).await.unwrap();
        assert_eq!(server.read_i32().await.unwrap(), 0);
        server.write_u32(1).await.unwrap();
        server.write_all(&cap(Capability::VNC_AUTH)).await.unwrap();
        assert_eq!(server.read_i32().await.unwrap(), 2);
        server.write_all(&challenge).await.unwrap();
        let mut response = [0u8; 16];
        server.read_exact(&mut response).await.unwrap();
        // ServerInit extension: 1 server message, 0 client messages, 2 encodings.
        let mut extension = vec![0, 1, 0, 0, 0, 2, 0, 0];
        extension.extend_from_slice(&[0x77; 3 * 16]);
        serve_result_and_init(&mut server, b"tight-desk", &extension).await;
        // A Bell after ServerInit proves the client consumed exactly the extension.
        server.write_u8(2).await.unwrap();
        response
    });

    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_password("secret42"))
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::Tight(TightAuth::VncAuth)
    );
    assert!(negotiated.classification().is_unencrypted());
    assert!(negotiated.session().weak_auth);
    assert_eq!(negotiated.identity(), None);

    let mut rfb = negotiated.into_client();
    let init = rfb.init(false).await.unwrap();
    assert_eq!(init.name, "tight-desk");
    let message = rfb.read_server_message(&init.pixel_format).await.unwrap();
    assert_eq!(message, transitus_rfb::ServerMessage::Bell);
    assert_eq!(
        server.await.unwrap(),
        vnc_auth_response(b"secret42", &challenge)
    );
}

fn server_key() -> RsaPrivateKey {
    RsaPrivateKey::from_pkcs8_der(RA2_SERVER_KEY_DER).unwrap()
}

/// Mock RA2 (type 5) server following the documented layout; returns the credentials
/// message it decrypted, or `None` if the client hung up after seeing the server key.
async fn ra2_server(mut io: DuplexStream) -> Option<Vec<u8>> {
    assert_eq!(serve_version_and_types(&mut io, &[2, 5]).await, 5);
    let key = server_key();
    let server_wire = WireKey::from_public_key(&key.to_public_key());
    io.write_all(&server_wire.to_bytes()).await.unwrap();
    let client_wire = WireKey::read(&mut io).await.ok()?;

    let len = usize::from(io.read_u16().await.unwrap());
    let mut encrypted = vec![0u8; len];
    io.read_exact(&mut encrypted).await.unwrap();
    let client_random = key.decrypt(Pkcs1v15Encrypt, &encrypted).unwrap();
    let server_random = [0x5Cu8; 16];
    let encrypted = client_wire
        .to_public_key()
        .unwrap()
        .encrypt(&mut rand::rng(), Pkcs1v15Encrypt, &server_random)
        .unwrap();
    io.write_u16(client_wire.byte_len() as u16).await.unwrap();
    io.write_all(&encrypted).await.unwrap();

    let c2s = Sha1::digest([&server_random[..], &client_random].concat());
    let s2c = Sha1::digest([&client_random[..], &server_random].concat());
    let mut secure = Ra2Stream::new(io, &s2c[..16], &c2s[..16]).unwrap();
    let server_bytes = server_wire.to_bytes();
    let client_bytes = client_wire.to_bytes();
    let mut client_hash = [0u8; 20];
    secure.read_exact(&mut client_hash).await.unwrap();
    assert_eq!(
        client_hash[..],
        Sha1::digest([&client_bytes[..], &server_bytes].concat())[..]
    );
    secure
        .write_all(&Sha1::digest([&server_bytes[..], &client_bytes].concat()))
        .await
        .unwrap();
    secure.write_all(&[1]).await.unwrap(); // username + password
    secure.flush().await.unwrap();
    let user_len = usize::from(secure.read_u8().await.unwrap());
    let mut credentials = vec![0u8; user_len];
    secure.read_exact(&mut credentials).await.unwrap();
    let pass_len = usize::from(secure.read_u8().await.unwrap());
    let mut password = vec![0u8; pass_len];
    secure.read_exact(&mut password).await.unwrap();
    credentials.push(b':');
    credentials.extend_from_slice(&password);
    // SecurityResult and ServerInit travel inside the EAX layer.
    serve_result_and_init(&mut secure, b"ra2-desk", &[]).await;
    Some(credentials)
}

struct AcceptAndStore;

impl IdentityPrompter for AcceptAndStore {
    fn confirm_identity<'a>(
        &'a self,
        identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        assert_eq!(identity.kind, IdentityKind::Ra2PublicKey);
        // RealVNC-style display fingerprint: 8 bytes, dash separated.
        assert_eq!(identity.display_fingerprint.len(), 8 * 3 - 1);
        assert_eq!(previous, None, "an unknown key has no previous fingerprint");
        Box::pin(async { TrustDecision::AcceptAndStore })
    }
}

/// Answers a changed-key prompt and records the `previous` fingerprint it was given.
struct ChangedKey {
    answer: TrustDecision,
    previous: Mutex<Vec<Option<Fingerprint>>>,
}

impl ChangedKey {
    fn new(answer: TrustDecision) -> Arc<Self> {
        Arc::new(Self {
            answer,
            previous: Mutex::new(Vec::new()),
        })
    }
}

impl IdentityPrompter for ChangedKey {
    fn confirm_identity<'a>(
        &'a self,
        _identity: &'a PresentedIdentity,
        previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        self.previous.lock().unwrap().push(previous);
        let answer = self.answer;
        Box::pin(async move { answer })
    }
}

fn ra2_negotiator(trust: ServerTrust) -> SecurityNegotiator {
    SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("alice")
                .with_password("s3cret"),
        )
        .with_trust(trust)
        .with_ra2_client_key(Arc::new(
            RsaPrivateKey::from_pkcs8_der(RA2_CLIENT_KEY_DER).unwrap(),
        ))
}

#[tokio::test]
async fn ra2_prompts_for_the_server_key_pins_it_and_encrypts_the_session() {
    let store = Arc::new(MemoryPinStore::new());
    let trust = ServerTrust::new(store.clone(), Arc::new(AcceptAndStore));

    let (client, server) = tokio::io::duplex(1 << 16);
    let (client, wire) = Tap::new(client);
    let server = tokio::spawn(ra2_server(server));
    let negotiated = ra2_negotiator(trust).negotiate(client).await.unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::Ra2(Ra2Variant::Ra2)
    );
    assert!(matches!(negotiated.stream(), SecureStream::Ra2(_)));
    assert_eq!(
        negotiated.classification().confidentiality,
        Confidentiality::Encrypted
    );
    assert!(!negotiated.session().weak_auth);
    assert_eq!(
        negotiated.identity().map(|identity| identity.kind),
        Some(IdentityKind::Ra2PublicKey)
    );
    assert_eq!(
        negotiated
            .identity()
            .map(|identity| identity.fingerprint.clone()),
        store.pinned_display(HOST, PORT, IdentityKind::Ra2PublicKey)
    );
    let init = negotiated.into_client().init(true).await.unwrap();
    assert_eq!(init.name, "ra2-desk");
    assert_eq!(server.await.unwrap().unwrap(), b"alice:s3cret");
    assert!(!contains(&wire.lock().unwrap(), b"s3cret"));

    let wire_key = WireKey::from_public_key(&server_key().to_public_key());
    assert_eq!(
        store.pinned(HOST, PORT, IdentityKind::Ra2PublicKey),
        Some(Fingerprint::of(&wire_key.to_bytes()))
    );
    // The RealVNC-style form the server shows is kept with the pin.
    let shown = store
        .pinned_display(HOST, PORT, IdentityKind::Ra2PublicKey)
        .expect("the display form is stored");
    assert_eq!(shown.len(), 8 * 3 - 1);

    // Second connection: pinned, so the fail-closed default prompter is never needed.
    let trust = ServerTrust::new(store, Arc::new(transitus_rfb::security::NoIdentityPrompter));
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(ra2_server(server));
    let negotiated = ra2_negotiator(trust).negotiate(client).await.unwrap();
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap().unwrap();
}

fn store_with_old_key() -> Arc<MemoryPinStore> {
    let store = Arc::new(MemoryPinStore::new());
    store
        .pin(
            HOST,
            PORT,
            IdentityKind::Ra2PublicKey,
            Fingerprint::of(b"old key"),
            None,
        )
        .unwrap();
    store
}

#[tokio::test]
async fn a_changed_ra2_key_that_is_not_accepted_aborts_before_the_client_sends_its_key() {
    let no_prompter: Option<TrustDecision> = None;
    for answer in [
        Some(TrustDecision::Reject),
        Some(TrustDecision::AcceptOnce),
        no_prompter,
    ] {
        let store = store_with_old_key();
        let trust = match answer {
            Some(answer) => ServerTrust::new(store.clone(), ChangedKey::new(answer)),
            None => ServerTrust::new(
                store.clone(),
                Arc::new(transitus_rfb::security::NoIdentityPrompter),
            ),
        };
        let (client, server) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(ra2_server(server));
        let err = ra2_negotiator(trust).negotiate(client).await.unwrap_err();
        assert!(
            matches!(
                &err,
                RfbError::UntrustedServer(u) if u.reason
                    == UntrustedReason::Changed { pinned: Fingerprint::of(b"old key") }
            ),
            "{answer:?}: {err:?}"
        );
        assert_eq!(server.await.unwrap(), None, "{answer:?}");
        assert_eq!(
            store.pinned(HOST, PORT, IdentityKind::Ra2PublicKey),
            Some(Fingerprint::of(b"old key")),
            "{answer:?}: the old pin is kept"
        );
    }
}

#[tokio::test]
async fn a_changed_ra2_key_prompts_and_accept_replaces_the_pin() {
    let store = store_with_old_key();
    let prompter = ChangedKey::new(TrustDecision::AcceptAndStore);
    let trust = ServerTrust::new(store.clone(), prompter.clone());
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(ra2_server(server));
    let negotiated = ra2_negotiator(trust).negotiate(client).await.unwrap();
    negotiated.into_client().init(true).await.unwrap();
    assert_eq!(server.await.unwrap().unwrap(), b"alice:s3cret");

    assert_eq!(
        *prompter.previous.lock().unwrap(),
        vec![Some(Fingerprint::of(b"old key"))]
    );
    let wire_key = WireKey::from_public_key(&server_key().to_public_key());
    assert_eq!(
        store.pinned(HOST, PORT, IdentityKind::Ra2PublicKey),
        Some(Fingerprint::of(&wire_key.to_bytes()))
    );

    // The replaced pin matches, so the next connection does not prompt.
    let trust = ServerTrust::new(store, Arc::new(transitus_rfb::security::NoIdentityPrompter));
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(ra2_server(server));
    let negotiated = ra2_negotiator(trust).negotiate(client).await.unwrap();
    negotiated.into_client().init(true).await.unwrap();
    server.await.unwrap().unwrap();
    assert_eq!(prompter.previous.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn types_whose_credentials_are_missing_are_never_selected() {
    // No password: VNC auth, RA2 and ARD are dropped, so only None remains.
    let (client, mut server) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let chosen = serve_version_and_types(&mut server, &[30, 5, 2, 1]).await;
        server.write_u32(0).await.unwrap();
        chosen
    });
    let negotiated = SecurityNegotiator::new(HOST, PORT)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(server.await.unwrap(), 1);
    assert_eq!(negotiated.security(), NegotiatedSecurity::None);
    assert!(negotiated.session().weak_auth);

    // Only VNC auth offered and no password: nothing is chosen.
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        server.read_exact(&mut greeting).await.unwrap();
        server.write_all(&[1, 2]).await.unwrap();
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::CredentialsRequired), "{err:?}");
}

#[tokio::test]
async fn a_tight_server_offering_only_vnc_auth_asks_for_the_password() {
    // What a TightVNC server on Windows sends: Tight, no tunnel, VNC auth as the only auth.
    let (client, mut server) = tokio::io::duplex(1024);
    let served = tokio::spawn(async move {
        assert_eq!(serve_version_and_types(&mut server, &[16]).await, 16);
        server.write_u32(0).await.unwrap();
        server.write_u32(1).await.unwrap();
        server.write_all(&cap(Capability::VNC_AUTH)).await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        sent
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .negotiate(client)
        .await
        .unwrap_err();
    assert!(matches!(err, RfbError::CredentialsRequired), "{err:?}");
    assert_eq!(err.to_string(), RfbError::CREDENTIALS_REQUIRED_TEXT);
    assert!(served.await.unwrap().is_empty(), "no auth type was chosen");
}

#[tokio::test]
async fn a_user_restricted_registry_refuses_a_downgrade_to_vnc_auth() {
    // The user pinned VeNCrypt; a server (or attacker) offering only VNC auth is refused.
    let mut registry = SecurityRegistry::new();
    registry.register(Arc::new(transitus_rfb::security::VencryptSecurity));
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        server.read_exact(&mut greeting).await.unwrap();
        server.write_all(&[2, 1, 2]).await.unwrap();
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_password("secret42"))
        .with_registry(registry)
        .negotiate(client)
        .await
        .unwrap_err();
    let RfbError::NoCommonSecurityType { offered, left_out } = &err else {
        panic!("expected no common security type, got {err:?}");
    };
    assert_eq!(offered, &[1, 2]);
    let not_selected = |id| LeftOut {
        id,
        because: LeftOutBecause::NotSelected,
    };
    assert_eq!(left_out, &[not_selected(1), not_selected(2)]);
    let text = err.to_string();
    assert!(
        text.contains("VNC Authentication (2) is not the session's security type"),
        "{text}"
    );
}

#[tokio::test]
async fn a_type_left_out_for_missing_credentials_says_which_ones_it_needs() {
    // ARD needs a user name as well as the password; the session only has the password.
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        server.read_exact(&mut greeting).await.unwrap();
        server.write_all(&[2, 30, 99]).await.unwrap();
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let err = SecurityNegotiator::new(HOST, PORT)
        .with_credentials(Credentials::new().with_password("secret42"))
        .with_registry(SecurityRegistry::with_extended())
        .negotiate(client)
        .await
        .unwrap_err();
    let RfbError::NoCommonSecurityType { left_out, .. } = &err else {
        panic!("expected no common security type, got {err:?}");
    };
    assert_eq!(
        left_out,
        &[
            LeftOut {
                id: 30,
                because: LeftOutBecause::NoLogin
            },
            LeftOut {
                id: 99,
                because: LeftOutBecause::Unsupported
            },
        ]
    );
    let text = err.to_string();
    assert!(text.contains("needs a user name and a password"), "{text}");
    assert!(text.contains("type 99 is not supported"), "{text}");
}

#[tokio::test]
async fn the_baseline_handshake_refuses_types_it_cannot_drive() {
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        server.write_all(b"RFB 003.008\n").await.unwrap();
        let mut greeting = [0u8; 12];
        server.read_exact(&mut greeting).await.unwrap();
        server.write_all(&[1, 19]).await.unwrap();
        let mut rest = Vec::new();
        let _ = server.read_to_end(&mut rest).await;
    });
    let mut rfb = RfbClient::new(client).with_security_registry(SecurityRegistry::with_extended());
    let err = rfb.handshake(b"pw").await.unwrap_err();
    assert!(matches!(err, RfbError::InvalidTransition(_)));
}

/// The fixture server of UltraVNC's MS-Logon II: the DH group, the key and the chained DES
/// decryption are written out here from the wire format, not shared with the client code.
mod ms_logon_ii {
    use des::Des;
    use des::cipher::{Array, BlockCipherDecrypt, KeyInit};

    use super::*;

    const PRIME: u64 = u64::MAX - 58;

    fn mod_pow(base: u64, exponent: u64) -> u64 {
        let (mut base, mut result) = (u128::from(base), 1u128);
        let modulus = u128::from(PRIME);
        for bit in 0..64 {
            if exponent >> bit & 1 == 1 {
                result = result * base % modulus;
            }
            base = base * base % modulus;
        }
        result as u64
    }

    fn decrypt(field: &mut [u8], key: &[u8; 8]) {
        let cipher = Des::new(&transitus_rfb::security::vnc_auth_key(key).into());
        let mut previous = *key;
        for chunk in field.as_chunks_mut::<8>().0 {
            let ciphertext = *chunk;
            let mut block = Array::from(ciphertext);
            cipher.decrypt_block(&mut block);
            *chunk = block.into();
            for (byte, mask) in chunk.iter_mut().zip(previous) {
                *byte ^= mask;
            }
            previous = ciphertext;
        }
    }

    fn text(field: &[u8]) -> &[u8] {
        &field[..field
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(field.len())]
    }

    #[tokio::test]
    async fn negotiates_with_a_server_offering_it_and_delivers_the_credentials() {
        let (client, mut server) = tokio::io::duplex(1 << 16);
        let server_private = 0x1357_9bdf_0246_8aceu64;
        let server = tokio::spawn(async move {
            // MS-Logon II next to VNC auth: the user name makes it the better choice.
            assert_eq!(serve_version_and_types(&mut server, &[2, 113]).await, 113);
            server.write_u64(5).await.unwrap();
            server.write_u64(PRIME).await.unwrap();
            server.write_u64(mod_pow(5, server_private)).await.unwrap();
            let client_public = server.read_u64().await.unwrap();
            let mut username = [0u8; 256];
            let mut password = [0u8; 64];
            server.read_exact(&mut username).await.unwrap();
            server.read_exact(&mut password).await.unwrap();
            let key = mod_pow(client_public, server_private).to_be_bytes();
            decrypt(&mut username, &key);
            decrypt(&mut password, &key);
            serve_result_and_init(&mut server, b"ultra-desk", &[]).await;
            (text(&username).to_vec(), text(&password).to_vec())
        });

        let negotiated = SecurityNegotiator::new(HOST, PORT)
            .with_credentials(
                Credentials::new()
                    .with_username("DOMAIN\\alice")
                    .with_password("s3cret"),
            )
            .negotiate(client)
            .await
            .unwrap();
        assert_eq!(negotiated.security(), NegotiatedSecurity::MsLogonIi);
        assert_eq!(
            negotiated.classification().confidentiality,
            Confidentiality::CredentialsOnly
        );
        assert!(negotiated.session().weak_auth);
        let init = negotiated.into_client().init(false).await.unwrap();
        assert_eq!(init.name, "ultra-desk");
        assert_eq!(
            server.await.unwrap(),
            (b"DOMAIN\\alice".to_vec(), b"s3cret".to_vec())
        );
    }

    #[tokio::test]
    async fn is_never_selected_without_a_username_and_password() {
        for credentials in [Credentials::new(), Credentials::new().with_password("pw")] {
            let (client, mut server) = tokio::io::duplex(1024);
            let server = tokio::spawn(async move {
                let chosen = serve_version_and_types(&mut server, &[113, 1]).await;
                server.write_u32(0).await.unwrap();
                chosen
            });
            SecurityNegotiator::new(HOST, PORT)
                .with_credentials(credentials)
                .negotiate(client)
                .await
                .unwrap();
            assert_eq!(server.await.unwrap(), 1);
        }
    }
}

/// Answers the question about sending the password to an unverified server with `agree` and
/// records what it was asked; refuses every identity.
struct Consent {
    agree: bool,
    asked: Mutex<Vec<UnverifiedLogin>>,
}

impl Consent {
    fn new(agree: bool) -> Arc<Self> {
        Arc::new(Self {
            agree,
            asked: Mutex::new(Vec::new()),
        })
    }

    fn asked(&self) -> Vec<UnverifiedLogin> {
        self.asked.lock().unwrap().clone()
    }
}

impl IdentityPrompter for Consent {
    fn confirm_identity<'a>(
        &'a self,
        _identity: &'a PresentedIdentity,
        _previous: Option<Fingerprint>,
    ) -> BoxFuture<'a, TrustDecision> {
        Box::pin(async { TrustDecision::Reject })
    }

    fn confirm_unverified_login<'a>(&'a self, login: &'a UnverifiedLogin) -> BoxFuture<'a, bool> {
        self.asked.lock().unwrap().push(login.clone());
        let agree = self.agree;
        Box::pin(async move { agree })
    }
}

/// A server that greets with `version`, sends `types` as its security offer and returns
/// everything the client writes after its version line.
async fn offer_and_listen(mut io: DuplexStream, version: &[u8; 12], types: &[u8]) -> Vec<u8> {
    io.write_all(version).await.unwrap();
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await.unwrap();
    io.write_all(types).await.unwrap();
    let mut rest = Vec::new();
    let _ = io.read_to_end(&mut rest).await;
    rest
}

fn guarded(trust: ServerTrust) -> SecurityNegotiator {
    SecurityNegotiator::new(HOST, PORT)
        .with_credentials(
            Credentials::new()
                .with_username("alice")
                .with_password("secret42"),
        )
        .with_trust(trust)
        .guard_unverified_servers(true)
}

#[tokio::test]
async fn a_pinned_server_offering_only_unverified_types_fails_closed_before_any_choice() {
    let cases: [(&'static [u8; 12], &'static [u8]); 3] = [
        // RFB 3.8: ARD, VNC auth and None offered.
        (b"RFB 003.008\n", &[3, 30, 2, 1]),
        // RFB 3.8: MS-Logon II and Tight.
        (b"RFB 003.008\n", &[2, 113, 16]),
        // RFB 3.3: the server dictates VNC auth.
        (b"RFB 003.003\n", &[0, 0, 0, 2]),
    ];
    for (version, types) in cases {
        let consent = Consent::new(true);
        let trust = ServerTrust::new(store_with_old_key(), consent.clone());
        let (client, server) = tokio::io::duplex(1024);
        let server = tokio::spawn(offer_and_listen(server, version, types));
        let err = guarded(trust).negotiate(client).await.unwrap_err();
        assert!(matches!(err, RfbError::DowngradeRefused), "{err:?}");
        assert_eq!(
            err.to_string(),
            "the server no longer offers secure authentication"
        );
        assert!(
            server.await.unwrap().is_empty(),
            "nothing is sent after the version"
        );
        assert!(
            consent.asked().is_empty(),
            "a pinned server is never asked about"
        );
    }
}

#[tokio::test]
async fn an_unguarded_negotiation_still_takes_vnc_auth_from_a_pinned_server() {
    // The guard is what refuses the downgrade: an explicit choice of types stays as it was.
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        assert_eq!(serve_version_and_types(&mut server, &[2]).await, 2);
        server.write_all(&[0x11; 16]).await.unwrap();
        let mut response = [0u8; 16];
        server.read_exact(&mut response).await.unwrap();
        server.write_u32(0).await.unwrap();
    });
    let trust = ServerTrust::new(store_with_old_key(), Consent::new(false));
    let negotiated = guarded(trust)
        .guard_unverified_servers(false)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(negotiated.security(), NegotiatedSecurity::VncAuth);
}

#[tokio::test]
async fn a_pinned_server_offering_ra2_still_connects_under_the_guard() {
    let store = Arc::new(MemoryPinStore::new());
    let wire_key = WireKey::from_public_key(&server_key().to_public_key());
    store
        .pin(
            HOST,
            PORT,
            IdentityKind::Ra2PublicKey,
            Fingerprint::of(&wire_key.to_bytes()),
            None,
        )
        .unwrap();
    let consent = Consent::new(false);
    let trust = ServerTrust::new(store, consent.clone());
    let (client, server) = tokio::io::duplex(1 << 16);
    let server = tokio::spawn(ra2_server(server));
    let negotiated = ra2_negotiator(trust)
        .guard_unverified_servers(true)
        .negotiate(client)
        .await
        .unwrap();
    assert_eq!(
        negotiated.security(),
        NegotiatedSecurity::Ra2(Ra2Variant::Ra2)
    );
    negotiated.into_client().init(true).await.unwrap();
    assert_eq!(server.await.unwrap().unwrap(), b"alice:s3cret");
    assert!(consent.asked().is_empty());
}

#[tokio::test]
async fn an_unpinned_server_gets_the_password_over_vnc_auth_only_with_consent() {
    // Refused: the client neither chooses the type nor answers a challenge.
    let consent = Consent::new(false);
    let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), consent.clone());
    let (client, server) = tokio::io::duplex(1024);
    let server = tokio::spawn(offer_and_listen(server, b"RFB 003.008\n", &[2, 2, 1]));
    let err = guarded(trust).negotiate(client).await.unwrap_err();
    assert!(matches!(err, RfbError::PasswordWithheld), "{err:?}");
    assert!(server.await.unwrap().is_empty(), "nothing is sent");
    assert_eq!(
        consent.asked(),
        [UnverifiedLogin {
            host: HOST.into(),
            port: PORT,
            security_type: 2,
        }]
    );
    assert_eq!(consent.asked()[0].security_name(), "VNC Authentication");

    // Agreed: VNC auth runs as before.
    let consent = Consent::new(true);
    let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), consent.clone());
    let challenge = [0x33u8; 16];
    let (client, mut server) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        assert_eq!(serve_version_and_types(&mut server, &[2, 1]).await, 2);
        server.write_all(&challenge).await.unwrap();
        let mut response = [0u8; 16];
        server.read_exact(&mut response).await.unwrap();
        server.write_u32(0).await.unwrap();
        response
    });
    let negotiated = guarded(trust).negotiate(client).await.unwrap();
    assert_eq!(negotiated.security(), NegotiatedSecurity::VncAuth);
    assert_eq!(
        server.await.unwrap(),
        vnc_auth_response(b"secret42", &challenge)
    );
    assert_eq!(consent.asked().len(), 1);
}

#[tokio::test]
async fn an_unpinned_tight_server_asks_only_when_its_inner_auth_takes_the_password() {
    // Tight with VNC auth inside: asked, and refused before the auth choice is sent.
    let consent = Consent::new(false);
    let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), consent.clone());
    let (client, mut server) = tokio::io::duplex(1024);
    let served = tokio::spawn(async move {
        assert_eq!(serve_version_and_types(&mut server, &[16]).await, 16);
        server.write_u32(0).await.unwrap();
        server.write_u32(1).await.unwrap();
        server.write_all(&cap(Capability::VNC_AUTH)).await.unwrap();
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        sent
    });
    let err = guarded(trust).negotiate(client).await.unwrap_err();
    assert!(matches!(err, RfbError::PasswordWithheld), "{err:?}");
    assert!(served.await.unwrap().is_empty(), "no auth type was chosen");
    assert_eq!(consent.asked()[0].security_type, 16);

    // None offered: nothing to ask about.
    let consent = Consent::new(false);
    let trust = ServerTrust::new(Arc::new(MemoryPinStore::new()), consent.clone());
    let (client, mut server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        assert_eq!(serve_version_and_types(&mut server, &[1]).await, 1);
        server.write_u32(0).await.unwrap();
    });
    let negotiated = guarded(trust).negotiate(client).await.unwrap();
    assert_eq!(negotiated.security(), NegotiatedSecurity::None);
    assert!(consent.asked().is_empty());
}
