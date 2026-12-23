//! The graphics pipeline extension (MS-RDPEGFX), offered when a session turns H.264 on
//! ([`crate::ChannelConfig::h264`]) or the pipeline itself ([`crate::RdpConfig::graphics_pipeline`]),
//! with or without H.264.
//!
//! - **The decoder.** H.264 decodes with `rust_h264`, written in Rust and compiled in
//!   (`graphics::decoder`); each connection starts its own.
//! - **Negotiation.** With H.264, the connection announces the pipeline
//!   (`SUPPORT_DYN_VC_GFX_PROTOCOL` in the client core data) and registers its dynamic channel,
//!   which advertises capability versions 10.7 down to 10 (AVC444, which the decoder serves by
//!   returning the 4:2:0 planes `ironrdp-egfx` combines), then 8.1 (AVC420) and 8. The server
//!   picks the set it prefers; Windows sends AVC444 only when its policy prioritises it.
//!   Without H.264 but with the pipeline on, it advertises 10.7 down to 10 with AVC turned
//!   off, then 8: the server then draws with RemoteFX Progressive, ClearCodec, planar and the
//!   other codecs `ironrdp-egfx` decodes itself. The confirmed set is logged at INFO once per
//!   channel open ("graphics pipeline capabilities confirmed", its `version` and `avc`).
//! - **Without either.** The connection offers no graphics pipeline at all and the server draws
//!   with RemoteFX, planar or plain bitmaps. Those classic codecs stay advertised in every case,
//!   for servers without the pipeline.
//! - **Output.** The session composites the pipeline's surfaces into the session image after
//!   each PDU (`ironrdp-session`'s `composite_graphics_pipeline`, through `GuardedPipeline`)
//!   and reports the changed region like any other update; a `ResetGraphics` resizes that image,
//!   which the session follows.
//! - **Failure.** A message the pipeline refuses, an H.264 update the decoder cannot decode
//!   included, ends the connection; the session then reconnects with the classic codecs only
//!   and says why (`GraphicsFallback`, [`crate::session::ConnectionInfo::graphics_pipeline_failed`]).
//!
//! Decoding runs on the session's own thread, inside the PDU it arrived with.

mod decoder;
mod guard;

use ironrdp_connector::ClientConnector;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::decode::{DecoderFactory, H264Decoder};
use ironrdp_egfx::pdu::{
    CapabilitiesV8Flags, CapabilitiesV10Flags, CapabilitiesV81Flags, CapabilitiesV103Flags,
    CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitySet,
};

pub(crate) use self::guard::{GraphicsFallback, GuardedPipeline};

/// How one connection lets the server draw.
enum Drawing {
    /// Only the classic codecs of the bitmap capabilities (RemoteFX, planar, bitmaps).
    Classic,
    /// The graphics pipeline, with H.264 when there is a decoder. The classic codecs stay
    /// advertised, for a server without the pipeline.
    Pipeline {
        decoder: Option<Box<dyn H264Decoder>>,
    },
}

/// What one connection offers the server for drawing.
pub(crate) struct GraphicsOffer {
    drawing: Drawing,
}

impl GraphicsOffer {
    /// The offer for a session that turned H.264 on or off (`h264`) and the graphics pipeline
    /// on or off (`pipeline`). H.264 brings the pipeline with a decoder; otherwise the pipeline
    /// comes without H.264 when `pipeline` is on, and the session keeps the classic codecs when
    /// it is off.
    pub(crate) fn open(h264: bool, pipeline: bool) -> Self {
        if h264 {
            return Self::with_decoder(Box::new(decoder::RustH264Decoder::new()));
        }
        let drawing = if pipeline {
            Drawing::Pipeline { decoder: None }
        } else {
            Drawing::Classic
        };
        Self { drawing }
    }

    /// Only the classic codecs, whatever the session asked for.
    pub(crate) fn classic() -> Self {
        Self {
            drawing: Drawing::Classic,
        }
    }

    fn with_decoder(decoder: Box<dyn H264Decoder>) -> Self {
        Self {
            drawing: Drawing::Pipeline {
                decoder: Some(decoder),
            },
        }
    }

    /// Announces the graphics pipeline on `connector` and registers its channel on the
    /// connector's DRDYNVC channel when the offer has the pipeline; changes nothing otherwise.
    pub(crate) fn attach(self, connector: &mut ClientConnector) {
        let Drawing::Pipeline { decoder } = self.drawing else {
            return;
        };
        let Some(drdynvc) = connector
            .static_channels
            .get_by_type_mut::<DrdynvcClient>()
            .and_then(|channel| channel.channel_processor_downcast_mut::<DrdynvcClient>())
        else {
            tracing::warn!(
                "no dynamic channel support on this connection; graphics pipeline not offered"
            );
            return;
        };
        let capabilities = PipelineCapabilities::for_decoder(decoder.is_some());
        drdynvc.attach_dynamic_channel(GuardedPipeline::new(Self::client(
            capabilities,
            decoder,
            surface_decoders(),
        )));
        connector.config.support_dyn_vc_gfx_protocol = true;
    }

    /// The pipeline client. `decoder` serves the first surface that sends H.264 and `factory`
    /// every other one, so no two streams share a decoder; without a decoder there is no H.264
    /// and no factory.
    fn client(
        capabilities: PipelineCapabilities,
        decoder: Option<Box<dyn H264Decoder>>,
        factory: DecoderFactory,
    ) -> GraphicsPipelineClient {
        let with_decoder = decoder.is_some();
        let client = GraphicsPipelineClient::new(Box::new(capabilities), decoder);
        if with_decoder {
            client.with_h264_decoder_factory(factory)
        } else {
            client
        }
    }
}

/// Makes the decoder of one more surface's H.264 stream. Like the connection's first decoder it
/// returns the YUV planes, which the pipeline requires of every decoder it holds.
fn surface_decoders() -> DecoderFactory {
    Box::new(|| Some(Box::new(decoder::RustH264Decoder::new()) as Box<dyn H264Decoder>))
}

/// The pipeline's handler: the capability sets it advertises, newest first, by whether there
/// is an H.264 decoder, and what the server confirmed. Decoded output is composited by
/// `ironrdp-session`, so no other callback is needed.
///
/// Every set keeps the small bitmap cache (16 MB, MS-RDPEGFX 3.3.1.4): the cache bound is the
/// memory limit against a hostile server. The pipeline drops the sets its decoder cannot honour
/// before it sends them (a decoder without planes keeps only 8.1 and 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PipelineCapabilities {
    /// With an H.264 decoder: AVC444 and AVC420.
    H264,
    /// Without one: RemoteFX Progressive, ClearCodec, planar and the other codecs the pipeline
    /// decodes itself.
    WithoutH264,
}

impl PipelineCapabilities {
    fn for_decoder(decoder: bool) -> Self {
        if decoder {
            Self::H264
        } else {
            Self::WithoutH264
        }
    }

    /// The capability sets to advertise.
    fn sets(self) -> Vec<CapabilitySet> {
        match self {
            Self::H264 => Self::with_h264(),
            Self::WithoutH264 => Self::without_h264(),
        }
    }

    /// The version 10 sets with H.264 (each implies AVC444), then 8.1 with AVC420 and 8.
    fn with_h264() -> Vec<CapabilitySet> {
        vec![
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_6 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_5 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_4 {
                flags: CapabilitiesV104Flags::SMALL_CACHE,
            },
            // Version 10.3 always has the small cache and no flag for it.
            CapabilitySet::V10_3 {
                flags: CapabilitiesV103Flags::empty(),
            },
            CapabilitySet::V10_2 {
                flags: CapabilitiesV10Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_1,
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE,
            },
            CapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
        ]
    }

    /// The version 10 sets with AVC turned off, then 8. Version 10.1 has no flags and always
    /// implies AVC, and 8.1 adds nothing to 8 without AVC420, so neither is offered.
    fn without_h264() -> Vec<CapabilitySet> {
        vec![
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE | CapabilitiesV107Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_6 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_5 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_4 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_3 {
                flags: CapabilitiesV103Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_2 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
            },
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
        ]
    }

    /// The version of `set` as MS-RDPEGFX names it ("10.7"), and whether it lets the server
    /// send H.264.
    fn describe(set: &CapabilitySet) -> (&'static str, bool) {
        match set {
            CapabilitySet::V8 { .. } => ("8", false),
            CapabilitySet::V8_1 { flags } => {
                ("8.1", flags.contains(CapabilitiesV81Flags::AVC420_ENABLED))
            }
            CapabilitySet::V10 { flags } => {
                ("10", !flags.contains(CapabilitiesV10Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_1 => ("10.1", true),
            CapabilitySet::V10_2 { flags } => {
                ("10.2", !flags.contains(CapabilitiesV10Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_3 { flags } => {
                ("10.3", !flags.contains(CapabilitiesV103Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_4 { flags } => {
                ("10.4", !flags.contains(CapabilitiesV104Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_5 { flags } => {
                ("10.5", !flags.contains(CapabilitiesV104Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_6 { flags } | CapabilitySet::V10_6Err { flags } => {
                ("10.6", !flags.contains(CapabilitiesV104Flags::AVC_DISABLED))
            }
            CapabilitySet::V10_7 { flags } => {
                ("10.7", !flags.contains(CapabilitiesV107Flags::AVC_DISABLED))
            }
            CapabilitySet::V12_1 { .. } => ("12.1", true),
            CapabilitySet::V12_2 { .. } => ("12.2", true),
        }
    }
}

impl GraphicsPipelineHandler for PipelineCapabilities {
    fn capabilities(&self) -> Vec<CapabilitySet> {
        self.sets()
    }

    fn on_capabilities_confirmed(&mut self, caps: &CapabilitySet) {
        let (version, avc) = Self::describe(caps);
        tracing::info!(version, avc, "graphics pipeline capabilities confirmed");
    }

    fn on_reset_graphics_rejected(&mut self, width: u32, height: u32) {
        tracing::warn!(
            width,
            height,
            "the server asked for a graphics output larger than the pipeline allows"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use ironrdp_core::{Decode as _, ReadCursor, encode_vec};
    use ironrdp_dvc::DvcProcessor as _;
    use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult};
    use ironrdp_egfx::pdu::{
        Avc420BitmapStream, CapabilitiesAdvertisePdu, CapabilitiesConfirmPdu, CapabilityVersion,
        Codec1Type, CreateSurfacePdu, GfxPdu, PixelFormat, QuantQuality, ResetGraphicsPdu,
        WireToSurface1Pdu,
    };
    use ironrdp_pdu::gcc::ClientEarlyCapabilityFlags;
    use ironrdp_pdu::geometry::ExclusiveRectangle;
    use transitus_core::logging::Secret;

    use super::*;
    use crate::config::{Credentials, RdpConfig, Target};
    use crate::display::DesktopLayout;

    /// A decoder that is never asked to decode and returns no planes: negotiation only.
    struct Idle;

    impl H264Decoder for Idle {
        fn decode(&mut self, _data: &[u8]) -> DecoderResult<DecodedFrame> {
            unreachable!("negotiation only")
        }
    }

    /// Like [`Idle`], with the planes AVC444 needs.
    struct IdleWithPlanes;

    impl H264Decoder for IdleWithPlanes {
        fn decode(&mut self, _data: &[u8]) -> DecoderResult<DecodedFrame> {
            unreachable!("negotiation only")
        }

        fn supports_yuv420(&self) -> bool {
            true
        }
    }

    /// A TLS-only connector, so the GCC blocks can be read without CredSSP.
    fn connector() -> ClientConnector {
        let mut config = RdpConfig::new(
            "h",
            3389,
            Credentials::new("u", Secret::new("pw".to_owned())),
        );
        config.security = transitus_core::model::RdpSecurity::TlsOnly;
        let target = Target::saved(&config);
        ClientConnector::new(
            config
                .connector_config_for(&target, DesktopLayout::default(), None)
                .expect("config"),
            "127.0.0.1:3389".parse().expect("address"),
        )
        .with_static_channel(DrdynvcClient::new())
    }

    fn early_flags(connector: ClientConnector) -> ClientEarlyCapabilityFlags {
        crate::negotiation::client_blocks(connector, true)
            .expect("blocks")
            .core
            .optional_data
            .early_capability_flags
            .expect("early capability flags")
    }

    fn registers_pipeline(connector: &ClientConnector) -> bool {
        connector
            .static_channels
            .get_by_type::<DrdynvcClient>()
            .and_then(|channel| channel.channel_processor_downcast_ref::<DrdynvcClient>())
            .expect("drdynvc")
            .has_registered_dvc::<GuardedPipeline>()
    }

    /// The capability sets the channel of `client` sends when the server opens it.
    fn advertised(mut client: GraphicsPipelineClient) -> Vec<CapabilitySet> {
        let messages = client.start(7).expect("start");
        let [message] = messages.as_slice() else {
            panic!("one capabilities advertise, got {}", messages.len());
        };
        let bytes = encode_vec(message.as_ref()).expect("encode");
        let GfxPdu::CapabilitiesAdvertise(CapabilitiesAdvertisePdu(sets, extended)) =
            GfxPdu::decode(&mut ReadCursor::new(&bytes)).expect("decode")
        else {
            panic!("a capabilities advertise");
        };
        assert!(
            extended.is_empty(),
            "no extended capability sets are advertised"
        );
        sets.iter()
            .map(|set| set.parsed().expect("parsed").expect("a known version"))
            .collect()
    }

    fn v8_tail() -> [CapabilitySet; 2] {
        [
            CapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
            },
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
        ]
    }

    /// Opt-in on with a decoder: the core data announces the pipeline and its channel is
    /// registered.
    #[test]
    fn with_a_decoder_the_connection_announces_the_pipeline() {
        let mut connector = connector();
        GraphicsOffer::with_decoder(Box::new(Idle)).attach(&mut connector);

        assert!(connector.config.support_dyn_vc_gfx_protocol);
        assert!(registers_pipeline(&connector));
        assert!(
            early_flags(connector)
                .contains(ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL)
        );
    }

    /// A decoder with planes gets every version 10 set (AVC444) ahead of 8.1 and 8, all with
    /// the small cache.
    #[test]
    fn a_decoder_with_planes_advertises_the_version_10_sets_first() {
        let sets = advertised(GraphicsPipelineClient::new(
            Box::new(PipelineCapabilities::H264),
            Some(Box::new(IdleWithPlanes)),
        ));

        assert_eq!(sets, PipelineCapabilities::with_h264());
        let versions: Vec<_> = sets.iter().map(|set| set.version()).collect();
        assert_eq!(
            versions,
            [
                CapabilityVersion::V10_7,
                CapabilityVersion::V10_6,
                CapabilityVersion::V10_5,
                CapabilityVersion::V10_4,
                CapabilityVersion::V10_3,
                CapabilityVersion::V10_2,
                CapabilityVersion::V10_1,
                CapabilityVersion::V10,
                CapabilityVersion::V8_1,
                CapabilityVersion::V8,
            ]
        );
    }

    /// The pipeline drops every AVC444 set for a decoder without planes: 8.1 and 8 remain.
    #[test]
    fn a_decoder_without_planes_still_advertises_avc420_only() {
        let sets = advertised(GraphicsPipelineClient::new(
            Box::new(PipelineCapabilities::H264),
            Some(Box::new(Idle)),
        ));

        assert_eq!(sets, v8_tail());
    }

    /// Opt-in off: nothing about the pipeline reaches the server.
    #[test]
    fn without_the_opt_in_the_connection_offers_no_pipeline() {
        let mut connector = connector();
        GraphicsOffer::open(false, false).attach(&mut connector);

        assert!(!connector.config.support_dyn_vc_gfx_protocol);
        assert!(!registers_pipeline(&connector));
        assert!(
            !early_flags(connector)
                .contains(ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL)
        );
    }

    /// H.264 on brings the pipeline with a decoder that returns planes (so AVC444 too), whether
    /// the pipeline switch is on or off.
    #[test]
    fn h264_on_offers_the_pipeline_with_a_decoder_with_planes() {
        for pipeline in [false, true] {
            let offer = GraphicsOffer::open(true, pipeline);
            let Drawing::Pipeline {
                decoder: Some(decoder),
            } = &offer.drawing
            else {
                panic!("the pipeline with a decoder");
            };
            assert!(decoder.supports_yuv420());

            let mut connector = connector();
            offer.attach(&mut connector);
            assert!(connector.config.support_dyn_vc_gfx_protocol);
            assert!(registers_pipeline(&connector));
            let codecs = &connector.config.bitmap.as_ref().expect("bitmap").codecs;
            assert!(!codecs.0.is_empty(), "RemoteFX is still offered");
        }
    }

    /// Pipeline on, H.264 off: the pipeline is announced and registered without a decoder.
    #[test]
    fn the_pipeline_without_h264_has_no_decoder() {
        let offer = GraphicsOffer::open(false, true);
        assert!(matches!(offer.drawing, Drawing::Pipeline { decoder: None }));

        let mut connector = connector();
        offer.attach(&mut connector);
        assert!(registers_pipeline(&connector));
        assert!(
            early_flags(connector)
                .contains(ClientEarlyCapabilityFlags::SUPPORT_DYN_VC_GFX_PROTOCOL)
        );
    }

    /// Without a decoder the version 10 sets go out with AVC off, then 8; none lets the server
    /// send H.264, so the pipeline's own filter keeps every one of them.
    #[test]
    fn without_a_decoder_every_advertised_set_has_avc_off() {
        let sets = advertised(GraphicsPipelineClient::new(
            Box::new(PipelineCapabilities::WithoutH264),
            None,
        ));

        assert_eq!(sets, PipelineCapabilities::without_h264());
        let described: Vec<_> = sets.iter().map(PipelineCapabilities::describe).collect();
        assert_eq!(
            described,
            [
                ("10.7", false),
                ("10.6", false),
                ("10.5", false),
                ("10.4", false),
                ("10.3", false),
                ("10.2", false),
                ("10", false),
                ("8", false),
            ]
        );
    }

    /// The factory makes a new decoder with planes on every call.
    #[test]
    fn the_surface_factory_makes_distinct_decoders_with_planes() {
        let mut factory = surface_decoders();
        let first = factory().expect("a decoder");
        let second = factory().expect("a decoder");

        assert!(first.supports_yuv420());
        assert!(second.supports_yuv420());
        let address = |decoder: &dyn H264Decoder| std::ptr::from_ref(decoder).cast::<()>();
        assert_ne!(address(first.as_ref()), address(second.as_ref()));
    }

    /// A decoder that logs its label when asked to decode, then refuses.
    struct Labelled {
        label: usize,
        log: Arc<Mutex<Vec<usize>>>,
    }

    impl H264Decoder for Labelled {
        fn decode(&mut self, _data: &[u8]) -> DecoderResult<DecodedFrame> {
            self.log.lock().expect("log").push(self.label);
            Err(DecoderError::msg("recording only"))
        }
    }

    /// `pdu` as the server sends it: one ZGFX segment holding the data uncompressed.
    fn gfx(pdu: &GfxPdu) -> Vec<u8> {
        let mut segment = vec![0xE0, 0x04];
        segment.extend(encode_vec(pdu).expect("encode"));
        segment
    }

    fn square() -> ExclusiveRectangle {
        ExclusiveRectangle {
            left: 0,
            top: 0,
            right: 16,
            bottom: 16,
        }
    }

    fn avc420_update(surface_id: u16) -> Vec<u8> {
        let stream = Avc420BitmapStream {
            rectangles: vec![square()],
            quant_qual_vals: vec![QuantQuality {
                quantization_parameter: 20,
                progressive: false,
                quality: 100,
            }],
            data: &[0, 0, 0, 1, 9, 0xf0],
        };
        gfx(&GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id,
            codec_id: Codec1Type::Avc420,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: square(),
            bitmap_data: encode_vec(&stream).expect("encode stream"),
        }))
    }

    /// Two surfaces sending H.264 each decode with their own decoder: the connection's first
    /// decoder serves the first one and the factory makes one for the second.
    #[test]
    fn surfaces_do_not_share_a_decoder() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let made = Arc::new(AtomicUsize::new(0));
        let factory: DecoderFactory = Box::new({
            let (log, made) = (Arc::clone(&log), Arc::clone(&made));
            move || {
                Some(Box::new(Labelled {
                    label: made.fetch_add(1, Ordering::SeqCst) + 1,
                    log: Arc::clone(&log),
                }) as Box<dyn H264Decoder>)
            }
        });
        let first = Labelled {
            label: 0,
            log: Arc::clone(&log),
        };
        let mut client =
            GraphicsOffer::client(PipelineCapabilities::H264, Some(Box::new(first)), factory);

        let confirmed = CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
        };
        let _ = client.start(7).expect("start");
        let mut setup = vec![
            GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(&confirmed)),
            GfxPdu::ResetGraphics(ResetGraphicsPdu {
                width: 64,
                height: 64,
                monitors: Vec::new(),
            }),
        ];
        for surface_id in [1, 2] {
            setup.push(GfxPdu::CreateSurface(CreateSurfacePdu {
                surface_id,
                width: 16,
                height: 16,
                pixel_format: PixelFormat::XRgb,
            }));
        }
        for pdu in &setup {
            client.process(7, &gfx(pdu)).expect("setup");
        }

        for surface_id in [1, 2, 1, 2] {
            // The recording decoders refuse, which the pipeline reports as an error.
            let _ = client.process(7, &avc420_update(surface_id));
        }

        assert_eq!(*log.lock().expect("log"), [0, 1, 0, 1]);
        assert_eq!(made.load(Ordering::SeqCst), 1);
    }

    /// Without a decoder the factory is not attached, so it is never asked.
    #[test]
    fn without_a_decoder_the_factory_is_not_attached() {
        let made = Arc::new(AtomicUsize::new(0));
        let factory: DecoderFactory = Box::new({
            let made = Arc::clone(&made);
            move || {
                made.fetch_add(1, Ordering::SeqCst);
                None
            }
        });
        let mut client = GraphicsOffer::client(PipelineCapabilities::WithoutH264, None, factory);
        let _ = client.start(7).expect("start");
        assert_eq!(made.load(Ordering::SeqCst), 0);
    }

    /// A decoder gets the same list with the pipeline switch on as with H.264 alone.
    #[test]
    fn with_a_decoder_the_pipeline_switch_changes_nothing() {
        assert_eq!(
            PipelineCapabilities::for_decoder(true),
            PipelineCapabilities::H264
        );
        assert_eq!(
            PipelineCapabilities::for_decoder(false),
            PipelineCapabilities::WithoutH264
        );
        assert!(
            PipelineCapabilities::with_h264()
                .iter()
                .any(|set| PipelineCapabilities::describe(set).1)
        );
    }
}
