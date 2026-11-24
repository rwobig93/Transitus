//! A failing graphics pipeline, told apart from the session's other errors, and the classic
//! codecs for the rest of the session once it failed.
//!
//! `ironrdp-dvc` passes an error of a dynamic channel's processor on as the error of the whole
//! active stage, so a server whose pipeline output this client cannot parse ends the session.
//! [`GuardedPipeline`] keeps that error, and [`GraphicsFallback`] then makes the session's
//! reconnects offer only the classic codecs. A codec that fails on one update does not count:
//! the pipeline drops that update and goes on.

use ironrdp_core::impl_as_any;
use ironrdp_dvc::{DvcClientProcessor, DvcMessage, DvcProcessor};
use ironrdp_egfx::client::GraphicsPipelineClient;
use ironrdp_pdu::PduResult;
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_session::SessionResult;
use ironrdp_session::image::DecodedImage;

use super::{GraphicsOffer, H264Library};

/// The graphics pipeline's channel as a connection registers it: forwards everything to the
/// pipeline and keeps the first error the pipeline returned, then returns that error unchanged.
///
/// `ironrdp-session` composites only a pipeline it finds by its own type, which this wrapper
/// hides, so the session composites it itself after each PDU ([`Self::composite`]).
pub(crate) struct GuardedPipeline {
    pipeline: GraphicsPipelineClient,
    failure: Option<String>,
}

impl_as_any!(GuardedPipeline);

impl GuardedPipeline {
    pub(crate) fn new(pipeline: GraphicsPipelineClient) -> Self {
        Self {
            pipeline,
            failure: None,
        }
    }

    /// Why the pipeline failed, once it did.
    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// Paints what the pipeline decoded since the last call into `image`, following a
    /// `ResetGraphics` first (which resizes and clears it), and returns the region that changed:
    /// the whole image after a reset.
    pub(crate) fn composite(
        &mut self,
        image: &mut DecodedImage,
    ) -> SessionResult<Option<InclusiveRectangle>> {
        let composited = ironrdp_session::composite_graphics_pipeline(&mut self.pipeline, image)?;
        if composited.reset {
            return Ok(Some(InclusiveRectangle {
                left: 0,
                top: 0,
                right: image.width().saturating_sub(1),
                bottom: image.height().saturating_sub(1),
            }));
        }
        Ok(composited.region)
    }
}

impl DvcProcessor for GuardedPipeline {
    fn channel_name(&self) -> &str {
        self.pipeline.channel_name()
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        self.pipeline.start(channel_id)
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let result = self.pipeline.process(channel_id, payload);
        if let Err(error) = &result
            && self.failure.is_none()
        {
            self.failure = Some(crate::error::describe(error));
        }
        result
    }

    fn close(&mut self, channel_id: u32) {
        self.pipeline.close(channel_id);
    }
}

impl DvcClientProcessor for GuardedPipeline {}

/// What the connections of one session offer for drawing: as asked, until the graphics
/// pipeline of one of them failed; the classic codecs only from then on. Lives as long as the
/// session, so a session started anew offers the pipeline again.
#[derive(Debug, Default)]
pub(crate) struct GraphicsFallback {
    reason: Option<String>,
}

impl GraphicsFallback {
    /// The offer for the next connection (see [`GraphicsOffer::open`]).
    pub(crate) fn offer(&self, library: Option<&H264Library>, pipeline: bool) -> GraphicsOffer {
        if self.reason.is_some() {
            return GraphicsOffer::classic();
        }
        GraphicsOffer::open(library, pipeline)
    }

    /// The pipeline failed with `reason`; the first reason is kept.
    pub(crate) fn pipeline_failed(&mut self, reason: &str) {
        self.reason.get_or_insert_with(|| reason.to_owned());
    }

    /// Why the session's connections draw without the pipeline, once one failed.
    pub(crate) fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }
}

#[cfg(test)]
mod tests;
