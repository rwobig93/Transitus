//! The sign-in of an FTPS session waits for its certificate: when the certificate question is
//! rejected, explicit (`AUTH TLS`) and implicit FTPS alike end the connection before `USER` or
//! `PASS` are sent, and nothing is sent over the plain connection either. Once the certificate
//! is trusted the same session signs in.

mod common;

use std::sync::{Arc, Mutex, PoisonError};

use common::{FtpServer, Options, PASSWORD, Security, TestCert, USER, bounded};
use transitus_core::logging::Secret;
use transitus_ftp::{
    CertificateTrust, FtpConnectConfig, FtpError, FtpFs, FtpSecurity, MemoryPinStore, TcpDialer,
    TrustDecision, TrustPrompter, UntrustedCertificate,
};
use transitus_ssh::BoxFuture;

/// Answers every certificate question with `answer` and counts the questions.
struct Answering {
    answer: TrustDecision,
    asked: Mutex<usize>,
}

impl Answering {
    fn new(answer: TrustDecision) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: Mutex::new(0),
        })
    }

    fn asked(&self) -> usize {
        *self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl TrustPrompter for Answering {
    fn ask(&self, _: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        *self.asked.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        let answer = self.answer;
        Box::pin(async move { answer })
    }
}

#[tokio::test]
async fn a_rejected_certificate_ends_the_connection_before_the_sign_in() {
    for (security, tls) in [
        (Security::Explicit, FtpSecurity::ExplicitTls),
        (Security::Implicit, FtpSecurity::ImplicitTls),
    ] {
        let cert = TestCert::generate();
        let server = FtpServer::start(Options::tls(security, &cert)).await;
        let config = || {
            FtpConnectConfig::new(
                "127.0.0.1",
                server.addr.port(),
                tls,
                USER,
                Secret::new(PASSWORD.to_owned()),
            )
        };
        let trust = Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        )));

        let rejecting = Answering::new(TrustDecision::Reject);
        let rejected = bounded(FtpFs::connect(
            config(),
            Arc::new(TcpDialer),
            trust.clone(),
            rejecting.clone(),
        ))
        .await;
        assert!(
            matches!(rejected, Err(FtpError::CertificateRejected)),
            "{tls:?}: {rejected:?}"
        );
        assert_eq!(rejecting.asked(), 1, "{tls:?}: the user decided");
        assert_eq!(
            (server.count("USER"), server.count("PASS")),
            (0, 0),
            "{tls:?}: no user name and no password before the certificate is trusted"
        );

        let accepting = Answering::new(TrustDecision::AcceptOnce);
        bounded(FtpFs::connect(
            config(),
            Arc::new(TcpDialer),
            trust,
            accepting,
        ))
        .await
        .unwrap_or_else(|err| panic!("{tls:?}: {err}"));
        assert_eq!(
            (server.count("USER"), server.count("PASS")),
            (1, 1),
            "{tls:?}: a trusted certificate signs in"
        );
    }
}
