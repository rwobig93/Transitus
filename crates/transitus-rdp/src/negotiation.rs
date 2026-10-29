//! The flags of the server's RDP Negotiation Response, which `ironrdp-connector` keeps private:
//! a client may send extended client data (the monitor, message channel and multitransport
//! blocks) only to a server that set EXTENDED_CLIENT_DATA_SUPPORTED (MS-RDPBCGR 2.2.1.2.1,
//! 2.2.1.3.6), and the session needs to know before the Connect Initial whether its monitors go
//! out (`RdpConfig::settle_monitors`).

use ironrdp_connector::{
    ClientConnector, ClientConnectorState, ConnectorResult, MonotonicInstant, Sequence, State,
    Written,
};
use ironrdp_core::{WriteBuf, decode};
use ironrdp_pdu::PduHint;
use ironrdp_pdu::nego::{ConnectionConfirm, ResponseFlags};
use ironrdp_pdu::x224::X224;
use ironrdp_tokio::{Framed, FramedRead, FramedWrite, ShouldUpgrade};

/// The connector as a [`Sequence`], keeping the flags of the Connection Confirm it steps
/// through.
pub(crate) struct ResponseFlagsProbe<'a> {
    connector: &'a mut ClientConnector,
    flags: ResponseFlags,
}

impl<'a> ResponseFlagsProbe<'a> {
    pub(crate) fn new(connector: &'a mut ClientConnector) -> Self {
        Self {
            connector,
            flags: ResponseFlags::empty(),
        }
    }

    /// The flags of the Connection Confirm; empty until it arrived.
    pub(crate) fn flags(&self) -> ResponseFlags {
        self.flags
    }
}

impl Sequence for ResponseFlagsProbe<'_> {
    fn next_pdu_hint(&self) -> Option<&dyn PduHint> {
        self.connector.next_pdu_hint()
    }

    fn state(&self) -> &dyn State {
        self.connector.state()
    }

    fn step(
        &mut self,
        input: &[u8],
        received_at: Option<MonotonicInstant>,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written> {
        if matches!(
            self.connector.state,
            ClientConnectorState::ConnectionInitiationWaitConfirm { .. }
        ) && let Ok(X224(ConnectionConfirm::Response { flags, .. })) =
            decode::<X224<ConnectionConfirm>>(input)
        {
            self.flags = flags;
        }
        self.connector.step(input, received_at, output)
    }
}

/// `ironrdp_tokio::connect_begin` (X.224 negotiation up to the security upgrade), also
/// returning the flags of the server's RDP Negotiation Response.
pub(crate) async fn connect_begin<S>(
    framed: &mut Framed<S>,
    connector: &mut ClientConnector,
) -> ConnectorResult<(ShouldUpgrade, ResponseFlags)>
where
    S: FramedRead + FramedWrite,
{
    let mut probe = ResponseFlagsProbe::new(connector);
    let mut buf = WriteBuf::new();
    while !probe.connector.should_perform_security_upgrade() {
        ironrdp_tokio::single_sequence_step(framed, &mut probe, &mut buf).await?;
    }
    let flags = probe.flags();
    Ok((ironrdp_tokio::skip_connect_begin(connector), flags))
}

/// The X.224 Connection Request `connector` sends first.
#[cfg(test)]
pub(crate) fn connection_request(connector: &mut ClientConnector) -> Vec<u8> {
    let mut out = WriteBuf::new();
    connector
        .step(&[], None, &mut out)
        .expect("connection request");
    out.filled().to_vec()
}

/// The GCC blocks `connector` sends in its Connect Initial toward a server that did
/// (`extended_client_data`) or did not set EXTENDED_CLIENT_DATA_SUPPORTED, decoded from it.
#[cfg(test)]
pub(crate) fn client_blocks(
    mut connector: ClientConnector,
    extended_client_data: bool,
) -> ConnectorResult<ironrdp_pdu::gcc::ClientGccBlocks> {
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::x224::X224Data;

    let mut probe = ResponseFlagsProbe::new(&mut connector);
    let mut out = WriteBuf::new();
    probe.step(&[], None, &mut out)?;
    let confirm = encode_vec(&X224(ConnectionConfirm::Response {
        flags: if extended_client_data {
            ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED
        } else {
            ResponseFlags::empty()
        },
        protocol: ironrdp_pdu::nego::SecurityProtocol::SSL,
    }))
    .expect("confirm");
    probe.step(&confirm, None, &mut out)?;
    assert_eq!(
        probe
            .flags()
            .contains(ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED),
        extended_client_data
    );
    connector.mark_security_upgrade_as_done();
    out.clear();
    connector.step(&[], None, &mut out)?;
    let packet = decode::<X224<X224Data<'_>>>(out.filled()).expect("x224");
    let initial = decode::<ironrdp_pdu::mcs::ConnectInitial>(packet.0.data.as_ref())
        .expect("connect initial");
    Ok(initial.conference_create_request.gcc_blocks().clone())
}

#[cfg(test)]
mod tests {
    use ironrdp_core::encode_vec;
    use ironrdp_pdu::nego::SecurityProtocol;
    use ironrdp_tokio::TokioFramed;
    use tokio::io::{AsyncWriteExt as _, duplex};
    use transitus_core::logging::Secret;
    use transitus_core::model::RdpSecurity;

    use super::*;
    use crate::config::{Credentials, RdpConfig};
    use crate::display::DesktopLayout;

    fn connector() -> ClientConnector {
        let mut config = RdpConfig::new("h", 3389, Credentials::new("u", Secret::new("pw".into())));
        config.security = RdpSecurity::TlsOnly;
        ClientConnector::new(
            config
                .connector_config(DesktopLayout::default(), None)
                .expect("config"),
            "127.0.0.1:3389".parse().expect("addr"),
        )
    }

    fn confirm(flags: ResponseFlags) -> Vec<u8> {
        encode_vec(&X224(ConnectionConfirm::Response {
            flags,
            protocol: SecurityProtocol::SSL,
        }))
        .expect("confirm")
    }

    #[test]
    fn the_probe_keeps_the_flags_of_the_connection_confirm() {
        for flags in [
            ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED
                | ResponseFlags::DYNVC_GFX_PROTOCOL_SUPPORTED,
            ResponseFlags::DYNVC_GFX_PROTOCOL_SUPPORTED,
        ] {
            let mut connector = connector();
            let mut probe = ResponseFlagsProbe::new(&mut connector);
            let mut out = WriteBuf::new();
            probe.step(&[], None, &mut out).expect("connection request");
            assert_eq!(probe.flags(), ResponseFlags::empty());
            probe
                .step(&confirm(flags), None, &mut out)
                .expect("connection confirm");
            assert_eq!(probe.flags(), flags);
            assert!(connector.should_perform_security_upgrade());
        }
    }

    #[tokio::test]
    async fn connect_begin_stops_at_the_security_upgrade_with_the_flags() {
        let (client, mut server) = duplex(16 * 1024);
        server
            .write_all(&confirm(ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED))
            .await
            .expect("confirm");
        let mut connector = connector();
        let (_, flags) = connect_begin(&mut TokioFramed::new(client), &mut connector)
            .await
            .expect("negotiated");
        assert_eq!(flags, ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED);
        assert!(matches!(
            connector.state,
            ClientConnectorState::EnhancedSecurityUpgrade { .. }
        ));
    }
}
