//! The CredSSP step of an NLA connection, driven here so a connection closed by the peer can
//! be told apart by phase: only a close while CredSSP runs means the account was refused (see
//! [`crate::error::RdpError::from_credssp`]).
//!
//! `run_credssp` is `perform_credssp_step` of `ironrdp-async` 0.14.0 (`src/connector.rs`), which
//! is private and part of `connect_finalize`; the exchange itself is the public
//! `perform_credssp_with_context`. Compare it with that file whenever `ironrdp-tokio` or
//! `ironrdp-async` is bumped.

use ironrdp_connector::credssp::{CredsspAuth, CredsspSequence, KerberosConfig};
use ironrdp_connector::{ClientConnector, ConnectorResult, ServerName};
use ironrdp_core::WriteBuf;
use ironrdp_tokio::{Framed, FramedRead, FramedWrite, NetworkClient};

/// Runs CredSSP on a connector in the `Credssp` state and completes it, so the rest of the
/// connection can continue with `ironrdp_tokio::connect_finalize`. Without a Kerberos
/// configuration the exchange is raw NTLM, with one SPNEGO with Kerberos preferred.
pub(crate) async fn run_credssp<S, N>(
    connector: &mut ClientConnector,
    framed: &mut Framed<S>,
    network_client: &mut N,
    server_name: ServerName,
    server_public_key: Vec<u8>,
    kerberos_config: Option<KerberosConfig>,
) -> ConnectorResult<()>
where
    S: FramedRead + FramedWrite,
    N: NetworkClient,
{
    let auth = kerberos_config.map_or(CredsspAuth::Ntlm, |config| {
        CredsspAuth::Negotiate(Some(config))
    });
    let (sequence, ts_request) =
        CredsspSequence::init_for_connector(connector, server_name, server_public_key, auth)?;
    let mut buf = WriteBuf::new();
    let sequence = ironrdp_tokio::perform_credssp_with_context(
        framed,
        network_client,
        &mut buf,
        sequence,
        ts_request,
    )
    .await?;
    connector.complete_credssp(sequence)
}

#[cfg(test)]
mod tests {
    use ironrdp_connector::ClientConnectorState;
    use ironrdp_pdu::nego::SecurityProtocol;
    use ironrdp_tokio::TokioFramed;
    use tokio::io::{AsyncReadExt as _, duplex};
    use transitus_core::logging::Secret;

    use super::*;
    use crate::config::{Credentials, RdpConfig};
    use crate::display::DesktopLayout;
    use crate::error::RdpError;
    use crate::kdc::KdcClient;

    #[tokio::test]
    async fn a_peer_that_closes_after_the_first_ts_request_is_a_refused_sign_in_during_credssp() {
        let config = RdpConfig::new(
            "h",
            3389,
            Credentials::new("alice", Secret::new("pw".into())),
        );
        let mut connector = ClientConnector::new(
            config
                .connector_config(DesktopLayout::default(), None)
                .expect("config"),
            "127.0.0.1:3389".parse().expect("addr"),
        );
        connector.state = ClientConnectorState::Credssp {
            selected_protocol: SecurityProtocol::HYBRID,
        };
        let (client, mut server) = duplex(16 * 1024);
        let peer = tokio::spawn(async move {
            // Takes the client's first TsRequest, then drops the connection.
            let mut first = [0u8; 1];
            server.read_exact(&mut first).await.expect("first request");
        });

        let error = run_credssp(
            &mut connector,
            &mut TokioFramed::new(client),
            &mut KdcClient,
            ServerName::new("h"),
            Vec::new(),
            None,
        )
        .await
        .expect_err("the peer closed");
        peer.await.expect("peer task");

        assert!(connector.should_perform_credssp(), "CredSSP did not finish");
        assert!(matches!(
            RdpError::from_credssp(&error, true),
            RdpError::Authentication(_)
        ));
        assert!(matches!(RdpError::from_connector(&error), RdpError::Io(_)));
    }
}
