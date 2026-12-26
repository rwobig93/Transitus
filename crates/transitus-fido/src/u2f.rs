//! U2F (CTAP1) authentication for USB keys without CTAP2: `U2F_AUTHENTICATE` of the FIDO U2F raw
//! message formats 1.2, carried in CTAPHID MSG frames.
//!
//! The key signs `sha256(application) || presence || counter || challenge`, which is the
//! authenticator data of a CTAP2 assertion followed by the client data hash, so [`Assertion`]
//! carries the answer unchanged. U2F keys sign with P-256 only and know no PIN and no user
//! verification. Key handles and answers are never logged.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::FidoError;
use crate::assertion::{AUTH_DATA_MIN, Assertion};
use crate::ctaphid::{CtapHid, Exchange, HidIo, KeepAlive, cmd};

const INS_AUTHENTICATE: u8 = 0x02;
/// P1: sign, which takes a touch.
const SIGN: u8 = 0x03;
/// P1: only tell whether the key holds the handle.
const CHECK_ONLY: u8 = 0x07;

const SW_NO_ERROR: u16 = 0x9000;
/// Waiting for a touch; the answer to [`CHECK_ONLY`] for a handle the key holds.
const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
/// The handle is not of this key.
const SW_WRONG_DATA: u16 = 0x6A80;
/// Some keys answer a handle of a length they never make with this.
const SW_WRONG_LENGTH: u16 = 0x6700;

/// The user presence byte and the counter before the signature.
const PRESENCE_AND_COUNTER: usize = 5;
/// How long the key may take to answer one message; it never holds one back for the touch.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(3);
/// The pause before a request the key wants a touch for is sent again.
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// One authenticator that takes raw U2F messages, or says that it has CTAP2.
pub trait U2fChannel {
    /// Whether the key speaks CTAP2, which is then the protocol to use.
    fn supports_ctap2(&self) -> bool;

    /// Sends one request APDU and returns the answer with its status word.
    fn message(&mut self, apdu: &[u8], exchange: Exchange<'_>) -> Result<Vec<u8>, FidoError>;
}

impl<T: HidIo> U2fChannel for CtapHid<T> {
    fn supports_ctap2(&self) -> bool {
        CtapHid::supports_ctap2(self)
    }

    fn message(&mut self, apdu: &[u8], exchange: Exchange<'_>) -> Result<Vec<u8>, FidoError> {
        self.transact(cmd::MSG, apdu, exchange)
    }
}

/// One `U2F_AUTHENTICATE` request.
#[derive(Clone, Copy)]
pub struct U2fAuthenticate<'a> {
    pub application: &'a str,
    /// Sent unchanged as the challenge parameter.
    pub client_data_hash: &'a [u8; 32],
    pub key_handle: &'a [u8],
    /// The pause between two requests while the key waits for the touch.
    pub retry_delay: Duration,
}

impl<'a> U2fAuthenticate<'a> {
    pub fn new(application: &'a str, client_data_hash: &'a [u8; 32], key_handle: &'a [u8]) -> Self {
        Self {
            application,
            client_data_hash,
            key_handle,
            retry_delay: RETRY_DELAY,
        }
    }

    /// The request as an extended length APDU.
    fn apdu(&self, control: u8) -> Result<Vec<u8>, FidoError> {
        let handle_len = u8::try_from(self.key_handle.len())
            .map_err(|_| FidoError::Protocol("a key handle over 255 bytes".into()))?;
        let mut data = Vec::with_capacity(65 + self.key_handle.len());
        data.extend_from_slice(self.client_data_hash);
        data.extend_from_slice(&Sha256::digest(self.application.as_bytes()));
        data.push(handle_len);
        data.extend_from_slice(self.key_handle);
        let len = u16::try_from(data.len()).expect("at most 320 bytes");

        let mut apdu = vec![0, INS_AUTHENTICATE, control, 0, 0];
        apdu.extend_from_slice(&len.to_be_bytes());
        apdu.extend_from_slice(&data);
        // Le: as much as there is.
        apdu.extend_from_slice(&[0, 0]);
        Ok(apdu)
    }

    /// Whether the key holds the handle; takes no touch.
    pub fn check<C: U2fChannel + ?Sized>(&self, channel: &mut C) -> Result<bool, FidoError> {
        let exchange = Exchange {
            timeout: MESSAGE_TIMEOUT,
            ..Exchange::default()
        };
        let (_, status) = split_status(channel.message(&self.apdu(CHECK_ONLY)?, exchange)?)?;
        match status {
            SW_CONDITIONS_NOT_SATISFIED => Ok(true),
            SW_WRONG_DATA | SW_WRONG_LENGTH => Ok(false),
            other => Err(unexpected(other)),
        }
    }

    /// Signs once the user touches the key. The request is sent again until the touch, the
    /// timeout of `exchange` or its cancel; [`FidoError::NoCredential`] when the key does not
    /// hold the handle.
    pub fn sign<C: U2fChannel + ?Sized>(
        &self,
        channel: &mut C,
        mut exchange: Exchange<'_>,
    ) -> Result<Assertion, FidoError> {
        let apdu = self.apdu(SIGN)?;
        let deadline = Instant::now() + exchange.timeout;
        loop {
            if exchange
                .cancelled
                .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                return Err(FidoError::Cancelled);
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(FidoError::Timeout)?;
            // The cancel flag stays here: it would send CTAPHID CANCEL, which U2F keys lack.
            let message = Exchange {
                timeout: remaining.min(MESSAGE_TIMEOUT),
                ..Exchange::default()
            };
            let (answer, status) = split_status(channel.message(&apdu, message)?)?;
            match status {
                SW_NO_ERROR => return self.assertion(&answer),
                SW_CONDITIONS_NOT_SATISFIED => {
                    if let Some(observer) = exchange.on_keepalive.as_mut() {
                        observer(KeepAlive::UserPresenceNeeded);
                    }
                    std::thread::sleep(self.retry_delay.min(remaining));
                }
                SW_WRONG_DATA | SW_WRONG_LENGTH => return Err(FidoError::NoCredential),
                other => return Err(unexpected(other)),
            }
        }
    }

    fn assertion(&self, answer: &[u8]) -> Result<Assertion, FidoError> {
        let (signed, signature) = answer
            .split_at_checked(PRESENCE_AND_COUNTER)
            .filter(|(_, signature)| !signature.is_empty())
            .ok_or_else(|| FidoError::Protocol("a U2F answer without a signature".into()))?;
        let mut auth_data = Vec::with_capacity(AUTH_DATA_MIN);
        auth_data.extend_from_slice(&Sha256::digest(self.application.as_bytes()));
        auth_data.extend_from_slice(signed);
        Ok(Assertion {
            credential: None,
            auth_data,
            signature: signature.to_vec(),
            user: None,
            number_of_credentials: None,
        })
    }
}

/// The answer without its trailing status word, and that word.
fn split_status(mut answer: Vec<u8>) -> Result<(Vec<u8>, u16), FidoError> {
    let status = answer
        .last_chunk::<2>()
        .map(|status| u16::from_be_bytes(*status))
        .ok_or_else(|| FidoError::Protocol("a U2F answer without a status".into()))?;
    answer.truncate(answer.len() - 2);
    Ok((answer, status))
}

fn unexpected(status: u16) -> FidoError {
    FidoError::Protocol(format!("U2F status 0x{status:04x}"))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::ctaphid::REPORT_SIZE;
    use crate::ctaphid::fake::{CID, FakeDevice, channel, packets};

    const APPLICATION: &str = "ssh:";
    const HANDLE: &[u8] = b"key-handle";
    const CHALLENGE: [u8; 32] = [0x5C; 32];

    fn request() -> U2fAuthenticate<'static> {
        U2fAuthenticate {
            retry_delay: Duration::ZERO,
            ..U2fAuthenticate::new(APPLICATION, &CHALLENGE, HANDLE)
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
            .collect()
    }

    /// A key that gives `answers`, each a U2F answer with its status word.
    fn key(answers: &[&[u8]]) -> CtapHid<FakeDevice> {
        channel(
            answers
                .iter()
                .flat_map(|answer| packets(CID, cmd::MSG, answer))
                .collect(),
        )
    }

    fn signed(counter: u8, signature: &[u8]) -> Vec<u8> {
        let mut answer = vec![1, 0, 0, 0, counter];
        answer.extend_from_slice(signature);
        answer.extend_from_slice(&[0x90, 0x00]);
        answer
    }

    /// The request bytes of each message the key was sent.
    fn requests(key: CtapHid<FakeDevice>) -> Vec<Vec<u8>> {
        let mut out: Vec<(usize, Vec<u8>)> = Vec::new();
        for report in key.into_inner().written {
            if report[4] & 0x80 != 0 {
                assert_eq!(report[4], cmd::MSG);
                let len = usize::from(u16::from_be_bytes([report[5], report[6]]));
                out.push((len, report[7..REPORT_SIZE].to_vec()));
            } else {
                out.last_mut()
                    .expect("a message began")
                    .1
                    .extend_from_slice(&report[5..]);
            }
        }
        out.into_iter()
            .map(|(len, mut data)| {
                data.truncate(len);
                data
            })
            .collect()
    }

    /// The APDU of [`request`] with control byte `control`.
    fn expected(control: u8) -> Vec<u8> {
        let mut apdu = vec![0x00, 0x02, control, 0x00, 0x00, 0x00, 75];
        apdu.extend_from_slice(&CHALLENGE);
        apdu.extend_from_slice(&Sha256::digest(b"ssh:"));
        apdu.push(10);
        apdu.extend_from_slice(HANDLE);
        apdu.extend_from_slice(&[0, 0]);
        apdu
    }

    #[test]
    fn u2f_sign_waits_for_the_touch_then_returns_authenticator_data() {
        let mut key = key(&[&[0x69, 0x85], &[0x69, 0x85], &signed(7, &[0xAB; 70])]);
        let mut waits = 0;

        let assertion = request()
            .sign(
                &mut key,
                Exchange {
                    on_keepalive: Some(&mut |state| {
                        assert_eq!(state, KeepAlive::UserPresenceNeeded);
                        waits += 1;
                    }),
                    ..Exchange::default()
                },
            )
            .expect("signed");

        assert_eq!(assertion.rp_id_hash(), Sha256::digest(b"ssh:").as_slice());
        assert_eq!((assertion.flags(), assertion.sign_count()), (1, 7));
        assert_eq!(assertion.auth_data.len(), AUTH_DATA_MIN);
        assert_eq!(assertion.signature, [0xAB; 70]);
        assert_eq!(waits, 2);
        assert_eq!(requests(key), [expected(3), expected(3), expected(3)]);
    }

    #[test]
    fn u2f_wrong_data_is_no_credential() {
        for status in [[0x6A, 0x80], [0x67, 0x00]] {
            assert_eq!(
                request()
                    .sign(&mut key(&[&status]), Exchange::default())
                    .err(),
                Some(FidoError::NoCredential)
            );
            assert_eq!(request().check(&mut key(&[&status])), Ok(false));
        }
    }

    #[test]
    fn a_check_asks_without_a_touch_whether_the_key_holds_the_handle() {
        let mut key = key(&[&[0x69, 0x85]]);
        assert_eq!(request().check(&mut key), Ok(true));
        assert_eq!(requests(key), [expected(7)]);
    }

    #[test]
    fn the_wait_for_the_touch_ends_at_the_timeout_and_at_a_cancel() {
        let never = || key(&[&[0x69, 0x85][..]; 200]);
        assert_eq!(
            U2fAuthenticate {
                retry_delay: Duration::from_millis(5),
                ..request()
            }
            .sign(
                &mut never(),
                Exchange {
                    timeout: Duration::from_millis(50),
                    ..Exchange::default()
                }
            )
            .err(),
            Some(FidoError::Timeout)
        );

        let cancelled = AtomicBool::new(false);
        let mut key = never();
        assert_eq!(
            request()
                .sign(
                    &mut key,
                    Exchange {
                        cancelled: Some(&cancelled),
                        on_keepalive: Some(&mut |_| cancelled.store(true, Ordering::Release)),
                        ..Exchange::default()
                    }
                )
                .err(),
            Some(FidoError::Cancelled)
        );
        assert_eq!(requests(key).len(), 1, "and sends no CTAPHID CANCEL");
    }

    #[test]
    fn a_broken_answer_is_a_protocol_error_that_quotes_only_the_status() {
        let answers: [&[u8]; 5] = [
            &[],
            &[0x90],
            &[0x90, 0x00],
            &[1, 0, 0, 0, 1, 0x90, 0x00],
            &[0xAB, 0xCD, 0x6F, 0x00],
        ];
        for answer in answers {
            let err = request()
                .sign(&mut key(&[answer]), Exchange::default())
                .expect_err("broken");
            assert!(matches!(err, FidoError::Protocol(_)), "{answer:?}: {err:?}");
            assert!(!err.to_string().contains("ab"), "{err}");
        }
        let long = [0u8; 256];
        let request = U2fAuthenticate::new(APPLICATION, &CHALLENGE, &long);
        assert!(matches!(
            request.sign(&mut key(&[]), Exchange::default()),
            Err(FidoError::Protocol(_))
        ));
    }

    /// The authentication example of the U2F raw message formats 1.2, section 8.2.
    #[test]
    fn the_example_of_the_specification_verifies() {
        let challenge: [u8; 32] =
            hex("ccd6ee2e47baef244d49a222db496bad0ef5b6f93aa7cc4d30c4821b3b9dbc57")
                .try_into()
                .expect("32 bytes");
        let mut answer = hex(concat!(
            "0100000001304402204b5f0cd17534cedd8c34ee09570ef542a353df4436030ce43d406de870b8",
            "47780220267bb998fac9b7266eb60e7cb0b5eabdfd5ba9614f53c7b22272ec10047a923f"
        ));
        answer.extend_from_slice(&[0x90, 0x00]);
        let request = U2fAuthenticate::new(
            "https://gstatic.com/securitykey/a/example.com",
            &challenge,
            HANDLE,
        );

        let assertion = request
            .sign(&mut key(&[&answer]), Exchange::default())
            .expect("signed");

        assert_eq!(
            assertion.auth_data,
            hex(concat!(
                "4b0be934baebb5d12d26011b69227fa5e86df94e7d94aa2949a89f2d493992ca",
                "0100000001"
            ))
        );
        let public_key = hex(concat!(
            "04d368f1b665bade3c33a20f1e429c7750d5033660c019119d29aa4ba7abc04aa7",
            "c80a46bbe11ca8cb5674d74f31f8a903f6bad105fb6ab74aefef4db8b0025e1d"
        ));
        let mut message = assertion.auth_data.clone();
        message.extend_from_slice(&challenge);
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            public_key,
        )
        .verify(&message, &assertion.signature)
        .expect("the signature covers the authenticator data and the challenge");
    }
}
