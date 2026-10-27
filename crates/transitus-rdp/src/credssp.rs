//! The CredSSP step of an NLA connection, driven here so a connection closed by the peer can
//! be told apart by phase: only a close while CredSSP runs means the account was refused (see
//! [`crate::error::RdpError::from_credssp`]).
//!
//! `run_credssp` mirrors `perform_credssp_step` and `resolve_generator` of `ironrdp-async`
//! 0.10.0 (`src/connector.rs`), which are private and part of `connect_finalize`. Compare it
//! with that file whenever `ironrdp-tokio` or `ironrdp-async` is bumped.

use ironrdp_connector::credssp::{CredsspProcessGenerator, CredsspSequence, KerberosConfig};
use ironrdp_connector::sspi::credssp::ClientState;
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::{
    ClientConnector, ClientConnectorState, ConnectorError, ConnectorErrorKind, ConnectorResult,
    ServerName, custom_err, general_err,
};
use ironrdp_core::WriteBuf;
use ironrdp_tokio::{Framed, FramedRead, FramedWrite, NetworkClient};

async fn resolve_generator(
    generator: &mut CredsspProcessGenerator<'_>,
    network_client: &mut impl NetworkClient,
) -> ConnectorResult<ClientState> {
    let mut state = generator.start();
    loop {
        match state {
            GeneratorState::Suspended(request) => {
                let response = network_client.send(&request).await?;
                state = generator.resume(Ok(response));
            }
            GeneratorState::Completed(client_state) => {
                break client_state
                    .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)));
            }
        }
    }
}

/// Runs CredSSP on a connector in the `Credssp` state and marks it done, so the rest of the
/// connection can continue with `ironrdp_tokio::connect_finalize`.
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
    let ClientConnectorState::Credssp { selected_protocol } = connector.state else {
        return Err(general_err!("invalid connector state for CredSSP sequence"));
    };
    let (mut sequence, mut ts_request) = CredsspSequence::init(
        connector.config.credentials.clone(),
        connector.config.domain.as_deref(),
        selected_protocol,
        server_name,
        server_public_key,
        kerberos_config,
    )?;
    let mut buf = WriteBuf::new();
    loop {
        let client_state = {
            let mut generator = sequence.process_ts_request(ts_request);
            resolve_generator(&mut generator, network_client).await?
        };
        buf.clear();
        let written = sequence.handle_process_result(client_state, &mut buf)?;
        if let Some(response_len) = written.size() {
            framed
                .write_all(&buf[..response_len])
                .await
                .map_err(|e| custom_err!("write all", e))?;
        }
        let Some(next_pdu_hint) = sequence.next_pdu_hint() else {
            break;
        };
        let pdu = framed
            .read_by_hint(next_pdu_hint)
            .await
            .map_err(|e| custom_err!("read frame by hint", e))?;
        if let Some(next_request) = sequence.decode_server_message(&pdu)? {
            ts_request = next_request;
        } else {
            break;
        }
    }
    connector.mark_credssp_as_done();
    Ok(())
}

#[cfg(test)]
mod tests {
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
            config.connector_config(DesktopLayout::default(), None),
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
