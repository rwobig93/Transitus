use super::*;

fn indication(user_data: &[u8]) -> Vec<u8> {
    ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(
        ironrdp_pdu::mcs::SendDataIndication {
            initiator_id: 1002,
            channel_id: 1003,
            user_data: std::borrow::Cow::Borrowed(user_data),
        },
    ))
    .expect("encode")
}

#[test]
fn xrdps_short_deactivate_all_is_recognised_and_nothing_else() {
    // totalLength 6, pduType DEACTIVATEALL | version 1, pduSource 1002.
    assert!(is_short_deactivate_all(&indication(&[
        6, 0, 0x16, 0, 0xEA, 0x03
    ])));
    // A demand active (type 1) of the same size, a full-size header, and garbage.
    assert!(!is_short_deactivate_all(&indication(&[
        6, 0, 0x11, 0, 0xEA, 0x03
    ])));
    assert!(!is_short_deactivate_all(&indication(&[
        10, 0, 0x16, 0, 0xEA, 0x03, 1, 0, 0, 0
    ])));
    assert!(!is_short_deactivate_all(&[3, 0, 0, 4]));
}

/// Share Data of type `pdu_type2` carrying `payload`, laid out as xrdp sends it on the IO
/// channel (IronRDP cannot encode updates).
fn share_data(pdu_type2: u8, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(18 + payload.len()).expect("small");
    let mut data = Vec::new();
    data.extend(total.to_le_bytes());
    data.extend([0x17, 0x00, 0xEA, 0x03]); // PDUTYPE_DATAPDU, pduSource 1002
    data.extend(0x0001_03EA_u32.to_le_bytes()); // shareId
    data.extend([0, 1]); // pad1, STREAM_LOW
    data.extend(total.to_le_bytes()); // uncompressedLength
    data.extend([pdu_type2, 0, 0, 0]); // pduType2, no compression
    data.extend(payload);
    indication(&data)
}

#[test]
fn slow_path_updates_are_recognised_and_finalization_messages_are_not() {
    const UPDATE: u8 = 0x02;
    const POINTER: u8 = 0x1B;
    const SYNCHRONIZE: u8 = 0x1F;
    assert!(is_slow_path_update(&share_data(UPDATE, &[1, 0, 0, 0])));
    assert!(is_slow_path_update(&share_data(POINTER, &[1, 0, 0, 0])));
    // messageType SYNCMSGTYPE_SYNC, targetUser 1002.
    assert!(!is_slow_path_update(&share_data(
        SYNCHRONIZE,
        &[1, 0, 0xEA, 0x03]
    )));
    assert!(!is_slow_path_update(&[3, 0, 0, 4]));
}

#[test]
fn a_servers_monitor_layout_pdu_is_a_stage_output_and_no_error() {
    const MONITOR_LAYOUT: u8 = 0x37;
    // A monitor count of 1 followed by one 20-byte monitor definition: (0, 0) to
    // (1023, 767), primary.
    let mut one = 1_u32.to_le_bytes().to_vec();
    for edge in [0_i32, 0, 1023, 767] {
        one.extend(edge.to_le_bytes());
    }
    one.extend(1_u32.to_le_bytes());
    let frame = share_data(MONITOR_LAYOUT, &one);
    assert!(!is_slow_path_update(&frame));
    let mut stage = ActiveStageBuilder {
        static_channels: ironrdp_svc::StaticChannelSet::new(),
        user_channel_id: 1007,
        io_channel_id: 1003,
        message_channel_id: None,
        share_id: 0x0001_03EA,
        compression_type: None,
        enable_server_pointer: true,
        pointer_software_rendering: false,
    }
    .build();
    let mut image = DecodedImage::new(PixelFormat::RgbA32, 16, 16);

    let outputs = stage
        .process(&mut image, Action::X224, &frame, None)
        .expect("the stage takes the Monitor Layout PDU");

    assert!(
        matches!(outputs.as_slice(), [ActiveStageOutput::MonitorLayout(monitors)] if monitors.len() == 1),
        "{outputs:?}"
    );
}
