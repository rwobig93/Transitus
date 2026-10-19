# IronRDP Connector

Abstract state machine to drive an RDP connection sequence.

This crate is part of the [IronRDP] project.

[IronRDP]: https://github.com/Devolutions/IronRDP

## Transitus patch: connect-time monitor data

`Config::desktop_monitors` (`Vec<DesktopMonitor>`) fills the TS_UD_CS_MONITOR and TS_UD_CS_MONITOR_EX blocks of the client GCC data, which the published connector always leaves out (`monitor: None`, `monitor_extended: None`).
Empty sends nothing, as before.
Otherwise the list needs 16 monitors at most, exactly one primary at (0, 0) and non-empty areas, or `create_gcc_blocks` returns a connector error; `desktop_size` should be the bounding box of the monitors.

The blocks are sent only to a server that set EXTENDED_CLIENT_DATA_SUPPORTED in its RDP Negotiation Response ([MS-RDPBCGR] 2.2.1.2.1, 2.2.1.3.6: a client must not send extended client data otherwise), which `ClientConnector::extended_client_data_supported` reports once the Connection Confirm was received (`connect_begin` returns after it, so a caller can still change `Config::desktop_size` and `desktop_monitors` for a server without the flag).
When the blocks are sent, `SUPPORT_MONITOR_LAYOUT_PDU` is added to the client `earlyCapabilityFlags` ([MS-RDPBCGR] 2.2.1.3.2).
Upstream IronRDP gates its monitor blocks on the same flag and sets the same early capability flag.

The same gate covers the other extended client data blocks the published connector sent unconditionally: the message channel block (TS_UD_CS_MCS_MSGCHANNEL) and, when `Config::multitransport_flags` is set, the multitransport block (TS_UD_CS_MULTITRANSPORT).
`SUPPORT_NET_CHAR_AUTODETECT` announces network auto-detect over that message channel, so it is added to `earlyCapabilityFlags` only when the message channel block is sent.
A server without the flag therefore gets none of these and assigns no message channel (`message_channel_id` stays `None`).

Why: a multi-monitor session starts with the real layout instead of one monitor followed by a display control layout and a Deactivate-Reactivate round, and xrdp (which ignores a display control layout of the current desktop size) applies it.
Drop this patch when upstream has an equivalent; it could be proposed upstream as is.

A server that receives monitor data may send a Monitor Layout PDU right after the Demand Active PDU ([MS-RDPBCGR] 1.3.1.1; xrdp always does), which the published connection finalization refuses as an "unexpected server message".
The patched `ConnectionFinalizationSequence` accepts it and keeps waiting for the Font Map PDU; the layout is only logged.
Upstream IronRDP (after 0.10.0) handles it and also stores the layout, which needs `ConnectionActivationState` to stop being `Copy`.
