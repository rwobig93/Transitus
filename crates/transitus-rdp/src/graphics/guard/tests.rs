use ironrdp_core::encode_vec;
use ironrdp_egfx::pdu::{
    CapabilitiesConfirmPdu, CapabilitiesV8Flags, CapabilitySet, Codec1Type, CreateSurfacePdu,
    EndFramePdu, GfxPdu, MapSurfaceToOutputPdu, PixelFormat, ResetGraphicsPdu, StartFramePdu,
    Timestamp, WireToSurface1Pdu,
};
use ironrdp_graphics::image_processing::PixelFormat as ImageFormat;
use ironrdp_graphics::zgfx;
use ironrdp_pdu::geometry::ExclusiveRectangle;

use super::*;
use crate::graphics::PipelineCapabilities;

const CHANNEL: u32 = 7;

fn started(mut pipeline: GraphicsPipelineClient) -> GraphicsPipelineClient {
    pipeline.start(CHANNEL).expect("start");
    pipeline
}

fn pipeline() -> GraphicsPipelineClient {
    started(GraphicsPipelineClient::new(
        Box::new(PipelineCapabilities::WithoutH264),
        None,
    ))
}

/// One server message as the channel carries it (an uncompressed RDP_SEGMENTED_DATA).
fn wire(pdu: &GfxPdu) -> Vec<u8> {
    zgfx::wrap_uncompressed(&encode_vec(pdu).expect("encode"))
}

/// A 4x2 output with one surface, then a frame painting two pixels at (1, 0) and (2, 0).
fn frame() -> Vec<GfxPdu> {
    let timestamp = Timestamp {
        milliseconds: 0,
        seconds: 0,
        minutes: 0,
        hours: 0,
    };
    vec![
        GfxPdu::CapabilitiesConfirm(CapabilitiesConfirmPdu::from_typed(&CapabilitySet::V8 {
            flags: CapabilitiesV8Flags::SMALL_CACHE,
        })),
        GfxPdu::ResetGraphics(ResetGraphicsPdu {
            width: 4,
            height: 2,
            monitors: Vec::new(),
        }),
        GfxPdu::CreateSurface(CreateSurfacePdu {
            surface_id: 1,
            width: 4,
            height: 2,
            pixel_format: PixelFormat::XRgb,
        }),
        GfxPdu::MapSurfaceToOutput(MapSurfaceToOutputPdu {
            surface_id: 1,
            output_origin_x: 0,
            output_origin_y: 0,
        }),
        GfxPdu::StartFrame(StartFramePdu {
            timestamp,
            frame_id: 1,
        }),
        // Uncompressed pixels are 32-bit little endian XRGB: B, G, R, X.
        GfxPdu::WireToSurface1(WireToSurface1Pdu {
            surface_id: 1,
            codec_id: Codec1Type::Uncompressed,
            pixel_format: PixelFormat::XRgb,
            destination_rectangle: ExclusiveRectangle {
                left: 1,
                top: 0,
                right: 3,
                bottom: 1,
            },
            bitmap_data: [0x99, 0x66, 0x33, 0xFF].repeat(2),
        }),
        GfxPdu::EndFrame(EndFramePdu { frame_id: 1 }),
    ]
}

fn rgb_at(image: &DecodedImage, x: usize, y: usize) -> [u8; 3] {
    let at = y * image.stride() + x * 4;
    image.data()[at..at + 3].try_into().expect("a pixel")
}

/// The session composites a guarded pipeline itself: after a frame the image has the output's
/// size and the painted pixels, and the whole image is reported (the reset cleared it).
#[test]
fn the_session_composites_the_guarded_pipeline() {
    let mut guarded = GuardedPipeline::new(pipeline());
    for pdu in frame() {
        guarded.process(CHANNEL, &wire(&pdu)).expect("processed");
    }
    let mut image = DecodedImage::new(ImageFormat::RgbA32, 1, 1);

    let region = guarded.composite(&mut image).expect("composited");

    assert_eq!((image.width(), image.height()), (4, 2));
    assert_eq!(
        region,
        Some(InclusiveRectangle {
            left: 0,
            top: 0,
            right: 3,
            bottom: 1,
        })
    );
    assert_eq!(rgb_at(&image, 1, 0), [0x33, 0x66, 0x99]);
    assert_eq!(rgb_at(&image, 2, 0), [0x33, 0x66, 0x99]);
    assert_ne!(rgb_at(&image, 0, 0), [0x33, 0x66, 0x99]);
    assert_eq!(guarded.composite(&mut image).expect("again"), None);
    assert_eq!(guarded.failure(), None, "nothing failed");
}

/// The guard paints exactly what `ironrdp-session` paints for an unwrapped pipeline.
#[test]
fn compositing_matches_the_unwrapped_pipeline() {
    let mut guarded = GuardedPipeline::new(pipeline());
    let mut plain = pipeline();
    for pdu in frame() {
        guarded.process(CHANNEL, &wire(&pdu)).expect("guarded");
        plain.process(CHANNEL, &wire(&pdu)).expect("plain");
    }
    let mut through_guard = DecodedImage::new(ImageFormat::RgbA32, 1, 1);
    let mut direct = DecodedImage::new(ImageFormat::RgbA32, 1, 1);

    guarded.composite(&mut through_guard).expect("guarded");
    ironrdp_session::composite_graphics_pipeline(&mut plain, &mut direct).expect("plain");

    assert_eq!(through_guard.data(), direct.data());
}

/// A message the pipeline refuses is kept as the failure and passed on unchanged.
#[test]
fn a_refused_message_is_kept_and_passed_on() {
    let mut guarded = GuardedPipeline::new(pipeline());
    let mut plain = pipeline();
    let garbage = zgfx::wrap_uncompressed(&[0xFF, 0xFF, 0xFF]);

    let Err(error) = guarded.process(CHANNEL, &garbage) else {
        panic!("refused");
    };
    let Err(expected) = plain.process(CHANNEL, &garbage) else {
        panic!("refused");
    };

    assert_eq!(error.to_string(), expected.to_string());
    let reason = crate::error::describe(&error);
    assert_eq!(guarded.failure(), Some(reason.as_str()));

    // The first failure stays.
    let _ = guarded.process(CHANNEL, &zgfx::wrap_uncompressed(&[0x01]));
    assert_eq!(guarded.failure(), Some(reason.as_str()));
}

/// Once the pipeline failed, the session's later connections offer only the classic codecs.
#[test]
fn after_a_failure_the_session_offers_the_classic_codecs_only() {
    let mut fallback = GraphicsFallback::default();
    assert!(matches!(
        fallback.offer(false, true).drawing,
        crate::graphics::Drawing::Pipeline { decoder: None }
    ));
    assert_eq!(fallback.reason(), None);

    fallback.pipeline_failed("bad PDU");
    fallback.pipeline_failed("another");

    assert!(matches!(
        fallback.offer(false, true).drawing,
        crate::graphics::Drawing::Classic
    ));
    assert_eq!(fallback.reason(), Some("bad PDU"));
}
