//! [`RdpDriver`]: IronRDP over the dialled stream, from the connect to the end of the active
//! stage.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ironrdp_connector::connection_activation::ConnectionActivationState;
use ironrdp_connector::credssp::{KdcResolution, KerberosConfig};
use ironrdp_connector::{
    ClientConnector, ConnectionOutcome, ConnectionResult, ConnectorResult, Sequence, ServerName,
    Written,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::pointer::DecodedPointer;
use ironrdp_pdu::Action;
use ironrdp_pdu::geometry::{InclusiveRectangle, Rectangle as _};
use ironrdp_pdu::nego::ResponseFlags;
use ironrdp_pdu::rdp::headers::{
    ShareControlHeader, ShareControlPdu, ShareDataHeader, ShareDataPdu,
};
use ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{FramedWrite as _, TokioFramed, split_tokio_framed};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::time::Instant;
use transitus_core::model::RdpSecurity;
use transitus_display::{CursorImage, DesktopSurfaces, Rect, TARGET_FRAME_RATE};

use super::route::{Attempt, Attempted, Route};
use super::{Command, ConnectionInfo, Context, Driver, Ended, RdpEvent};
use crate::channels::Channels;
use crate::channels::webauthn::{self, WebAuthnHub, WebAuthnOutput};
use crate::config::{RdpConfig, Target};
use crate::credssp::run_credssp;
use crate::display::{DesktopLayout, ResizeNegotiator};
use crate::error::RdpError;
use crate::gateway::GatewayLimits;
use crate::graphics::{GraphicsFallback, GuardedPipeline};
use crate::input::InputEncoder;
use crate::kdc::KdcClient;
use crate::multimonitor::{self, MultiMonitor};
use crate::negotiation;
use crate::pins::Fingerprint;
use crate::reconnect::RetryTarget;
use crate::redirect::RedirectHop;
use crate::stream::{Dialer, RdpStream};
use crate::tls::{CertificateTrust, public_key};

/// How long a user disconnect waits for the server to acknowledge the shutdown request.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);

type Reader = TokioFramed<ReadHalf<Box<dyn RdpStream>>>;
type Writer = TokioFramed<WriteHalf<Box<dyn RdpStream>>>;

/// How a Deactivation-Reactivation sequence ended.
enum Reactivated {
    /// The new desktop size, and the slow-path updates that arrived before it finished.
    Desktop(u16, u16, Vec<Vec<u8>>),
    Redirected(Box<ServerRedirectionPdu>),
}

/// The IronRDP state of one live connection.
struct Active {
    reader: Reader,
    writer: Writer,
    stage: ActiveStage,
    image: DecodedImage,
    /// The size the framebuffers have: the graphics pipeline resizes `image` itself on a
    /// `ResetGraphics`, which the framebuffers then follow.
    size: (u16, u16),
    activation: ironrdp_connector::connection_activation::ConnectionActivationFactory,
    /// Set by the display control channel when the server's capabilities arrive.
    display_control: Arc<AtomicBool>,
    /// The connection sent the monitor layout to the server (the server took extended client
    /// data), so the display control layout would repeat it.
    monitors_announced: bool,
}

/// What a successful attempt leaves for the active stage.
pub(super) struct Established {
    result: ConnectionResult,
    framed: TokioFramed<Box<dyn RdpStream>>,
    certificate: Fingerprint,
    display_control: Arc<AtomicBool>,
    monitors_announced: bool,
    layout: DesktopLayout,
    endpoint: String,
    gateway_limits: Option<GatewayLimits>,
}

/// The real [`Driver`]: IronRDP over the dialled stream.
pub(super) struct RdpDriver {
    config: RdpConfig,
    dialer: Dialer,
    trust: Arc<CertificateTrust>,
    surfaces: DesktopSurfaces,
    /// Where the server desktop's top-left lies in the monitor layout (see
    /// `multimonitor`); (0, 0) otherwise.
    origin: (u32, u32),
    active: Option<Active>,
    /// Clipboard and drive, smart card.
    channels: Channels,
    /// WebAuthn redirection, across the session's connections; `None` when it is off.
    webauthn: Option<WebAuthnHub>,
    /// What the connections offer for drawing; the classic codecs once the pipeline failed.
    graphics: GraphicsFallback,
    /// The server the live connection goes to.
    target: Target,
    route: Route,
}

impl Attempt for RdpDriver {
    type Connected = Established;

    /// Connects to `target` through `dialer`: up to the active stage, or to the Server
    /// Redirection PDU that sends the client elsewhere.
    async fn attempt(
        &mut self,
        target: &Target,
        dialer: &Dialer,
        cx: &mut Context,
    ) -> Result<Attempted<Established>, RdpError> {
        let endpoint = target.endpoint();
        let layout = cx.negotiator.connect_layout();
        let connection = dialer
            .dial()
            .await
            .map_err(|source| RdpError::from_dial(endpoint.clone(), source))?;
        let gateway_limits = connection.gateway_limits();
        let display_control = Arc::new(AtomicBool::new(false));
        let ready = display_control.clone();
        let drdynvc = webauthn::dynamic_channels(
            DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(move |_caps| {
                ready.store(true, Ordering::Release);
                Ok(Vec::new())
            })),
            self.webauthn
                .as_ref()
                .filter(|_| !gateway_limits.is_some_and(|limits| limits.webauthn_off)),
        );
        let mut connector = target.connector(
            self.config.resume.apply(
                ClientConnector::new(
                    self.config.connector_config_for(
                        target,
                        layout,
                        cx.negotiator.scale_override(),
                    )?,
                    connection.local_addr,
                )
                .with_static_channel(drdynvc),
            ),
        );
        self.channels.attach(
            &mut connector,
            &self.config.client_name,
            gateway_limits.unwrap_or_default(),
        );
        self.graphics
            .offer(self.config.channels.h264, self.config.graphics_pipeline)
            .attach(&mut connector);
        let connector_error = |e: ironrdp_connector::ConnectorError| RdpError::from_connector(&e);

        let mut framed = TokioFramed::new(connection.stream);
        let (should_upgrade, response_flags) =
            negotiation::connect_begin(&mut framed, &mut connector)
                .await
                .map_err(connector_error)?;
        let extended_client_data =
            response_flags.contains(ResponseFlags::EXTENDED_CLIENT_DATA_SUPPORTED);
        let monitors_announced = self.config.settle_monitors(
            &mut connector.config,
            extended_client_data,
            cx.negotiator.scale_override(),
        );
        let (stream, leftover) = framed.into_inner();
        // The target is checked like any server before the account reaches it; the
        // certificate inside a redirect PDU is never taken as trust.
        let (tls, certificate) = self.trust.upgrade(stream, &target.host, &endpoint).await?;
        let nla = self.config.security_in_use() == RdpSecurity::Nla;
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let server_key = public_key(&certificate)?;
        let stream: Box<dyn RdpStream> = Box::new(tls);
        let mut framed = TokioFramed::new_with_leftover(stream, leftover);
        let server_name = ServerName::new(target.host.clone());
        if connector.should_perform_credssp() {
            run_credssp(
                &mut connector,
                &mut framed,
                &mut KdcClient,
                server_name.clone(),
                server_key.clone(),
                self.kerberos(target),
            )
            .await
            .map_err(|e| RdpError::from_credssp(&e, nla))?;
        }
        let outcome = ironrdp_tokio::connect_finalize(
            upgraded,
            connector,
            &mut framed,
            &mut KdcClient,
            server_name,
            server_key,
            self.kerberos(target),
        )
        .await
        .map_err(|e| RdpError::from_finalize(&e, self.config.sends_password_on_connect()))?;
        let result = match outcome {
            ConnectionOutcome::Connected(result) => result,
            ConnectionOutcome::Redirected(pdu) => return Ok(Attempted::Redirected(pdu)),
        };
        Ok(Attempted::Connected(Established {
            result,
            framed,
            certificate: Fingerprint::of(&certificate),
            display_control,
            monitors_announced,
            layout,
            endpoint,
            gateway_limits,
        }))
    }
}

impl RdpDriver {
    pub(super) fn new(
        config: RdpConfig,
        dialer: Dialer,
        trust: Arc<CertificateTrust>,
        surfaces: DesktopSurfaces,
    ) -> Self {
        Self {
            channels: Channels::new(&config.channels),
            webauthn: WebAuthnHub::for_channels(&config.channels),
            target: Target::saved(&config),
            config,
            dialer,
            trust,
            surfaces,
            origin: (0, 0),
            active: None,
            route: Route::default(),
            graphics: GraphicsFallback::default(),
        }
    }

    async fn establish(&mut self, cx: &mut Context) -> Result<(), RdpError> {
        self.active = None;
        let saved = Target::saved(&self.config);
        let dialer = self.dialer.clone();
        // A connect that is dropped (timed out) leaves the route empty: the next one starts over.
        let mut route = std::mem::take(&mut self.route);
        let connected = route.connect(self, saved, dialer, cx).await;
        self.route = route;
        let (established, target) = connected?;
        self.target = target;
        self.activate(established, cx).await
    }

    /// Starts the active stage of a connected attempt.
    async fn activate(
        &mut self,
        established: Established,
        cx: &mut Context,
    ) -> Result<(), RdpError> {
        let Established {
            result,
            framed,
            certificate,
            display_control,
            monitors_announced,
            layout,
            endpoint,
            gateway_limits,
        } = established;
        self.channels.connected(&result);

        let size = result.desktop_size;
        let image = DecodedImage::new(PixelFormat::RgbA32, size.width, size.height);
        self.resize_framebuffer(size.width, size.height)?;
        cx.negotiator.reset(layout);
        let stage = ActiveStageBuilder {
            static_channels: result.static_channels,
            user_channel_id: result.user_channel_id,
            io_channel_id: result.io_channel_id,
            message_channel_id: result.message_channel_id,
            share_id: result.share_id,
            compression_type: result.compression_type,
            enable_server_pointer: result.enable_server_pointer,
            pointer_software_rendering: result.pointer_software_rendering,
        }
        .build();
        let (reader, writer) = split_tokio_framed(framed);
        self.active = Some(Active {
            reader,
            writer,
            stage,
            image,
            size: (size.width, size.height),
            activation: result.activation_factory,
            display_control,
            monitors_announced,
        });
        cx.emit(RdpEvent::Connected(ConnectionInfo {
            security: self.config.security_in_use(),
            certificate,
            endpoint,
            gateway_limits,
            graphics_pipeline_failed: self.graphics.reason().map(str::to_owned),
        }))
        .await;
        cx.emit(desktop_event(size.width, size.height, &cx.negotiator))
            .await;
        Ok(())
    }

    /// Kerberos (SPNEGO) when a KDC is known for the realm of the account signing in to
    /// `target`, plain NTLM otherwise: SPNEGO-wrapped NTLM is refused by some servers
    /// (FreeRDP 2), raw NTLM by none.
    fn kerberos(&self, target: &Target) -> Option<KerberosConfig> {
        let (username, domain) = self.config.account(target);
        let realm = crate::kdc::realm(username, domain)?;
        ironrdp_connector::sspi::detect_kdc_url(&realm)?;
        Some(KerberosConfig {
            // No KDC proxy: sspi finds the KDC of the realm itself.
            kdc_resolution: KdcResolution::KdcUrl(None),
            hostname: self.config.client_name.clone(),
        })
    }

    /// Ends the active loop with the hop a mid-session Server Redirection PDU asks for.
    fn redirected(&mut self, pdu: &ServerRedirectionPdu) -> Ended {
        match self.route.follow(pdu, &self.target, &self.dialer) {
            Ok((hop, _)) => Ended::Redirected(Box::new(hop)),
            Err(error) => Ended::Lost(error),
        }
    }

    fn resize_framebuffer(&mut self, width: u16, height: u16) -> Result<(), RdpError> {
        let size = (u32::from(width), u32::from(height));
        self.origin = self
            .config
            .monitors
            .as_ref()
            .map_or((0, 0), |monitors| monitors.server_origin(size));
        self.surfaces
            .resize(size.0, size.1)
            .map_err(|err| RdpError::Protocol(err.to_string()))
    }

    /// Copies an updated region of the decoded desktop into the framebuffers. The region is
    /// clipped to the desktop: IronRDP already skips tiles outside it (xrdp sends a few at the
    /// new size before its Deactivate-Reactivate sequence), so nothing outside was drawn.
    fn copy_region(
        &self,
        image: &DecodedImage,
        region: &InclusiveRectangle,
    ) -> Result<(), RdpError> {
        let bounds = Rect::new(0, 0, u32::from(image.width()), u32::from(image.height()));
        let reported = Rect::new(
            u32::from(region.left),
            u32::from(region.top),
            u32::from(region.width()),
            u32::from(region.height()),
        );
        let Some(rect) = reported.intersection(&bounds) else {
            return Ok(());
        };
        let stride = image.stride();
        let data = image.data();
        let row_bytes = rect.width as usize * 4;
        let mut pixels = Vec::with_capacity(row_bytes * rect.height as usize);
        for row in rect.y..rect.y + rect.height {
            let start = row as usize * stride + rect.x as usize * 4;
            let source = data
                .get(start..start + row_bytes)
                .ok_or_else(|| RdpError::Protocol("update outside the desktop".into()))?;
            // Opaque: the alpha byte of a remote desktop means nothing.
            pixels.extend(
                source
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|p| [p[0], p[1], p[2], 0xFF]),
            );
        }
        let (x, y) = self.origin;
        let at = Rect::new(rect.x + x, rect.y + y, rect.width, rect.height);
        self.surfaces
            .apply_update(at, &pixels)
            .map_err(|err| RdpError::Protocol(err.to_string()))
    }

    /// The Deactivation-Reactivation sequence (MS-RDPBCGR 1.3.1.3): a new desktop size, and
    /// the updates that arrived before it finished (see [`reactivation_step`]).
    async fn reactivate(&mut self, active: &mut Active) -> Result<Reactivated, RdpError> {
        let mut sequence = active.activation.create();
        let mut buf = WriteBuf::new();
        let mut early = Vec::new();
        loop {
            let written =
                reactivation_step(&mut active.reader, &mut sequence, &mut buf, &mut early)
                    .await
                    .map_err(|e| RdpError::from_connector(&e))?;
            if written.size().is_some() {
                active
                    .writer
                    .write_all(buf.filled())
                    .await
                    .map_err(|e| RdpError::Io(e.to_string()))?;
            }
            let state = sequence.connection_activation_state();
            if let ConnectionActivationState::Redirected { redirection } = state {
                return Ok(Reactivated::Redirected(redirection.clone()));
            }
            if let ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                static_channel_chunk_size,
                enable_server_pointer,
                pointer_software_rendering,
                ..
            } = state
            {
                active.image =
                    DecodedImage::new(PixelFormat::RgbA32, desktop_size.width, desktop_size.height);
                // Keeps the bulk decompression history across the sequence.
                if !active.stage.reactivate(
                    sequence.io_channel_id(),
                    sequence.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                ) {
                    return Err(RdpError::Protocol(
                        "invalid virtual channel chunk size".into(),
                    ));
                }
                self.resize_framebuffer(desktop_size.width, desktop_size.height)?;
                active.size = (desktop_size.width, desktop_size.height);
                return Ok(Reactivated::Desktop(
                    desktop_size.width,
                    desktop_size.height,
                    early,
                ));
            }
        }
    }

    /// Draws the slow-path updates that arrived during a reactivation, now that the new
    /// desktop is active; one that still fails is dropped (the server redraws after a
    /// reactivation anyway).
    fn replay(&self, active: &mut Active, early: &[Vec<u8>]) -> Result<(), RdpError> {
        for frame in early {
            match active
                .stage
                .process(&mut active.image, Action::X224, frame, None)
            {
                Ok(outputs) => {
                    for output in outputs {
                        if let ActiveStageOutput::GraphicsUpdate(region) = output {
                            self.copy_region(&active.image, &region)?;
                        }
                    }
                }
                Err(err) => tracing::debug!(error = %err, "an early update was dropped"),
            }
        }
        Ok(())
    }

    async fn active_loop(&mut self, active: &mut Active, cx: &mut Context) -> Ended {
        let mut frames = FramePacer::new();
        cx.drain_stale();
        loop {
            if let Err(ended) = self.step(active, cx, &mut frames).await {
                return ended;
            }
        }
    }

    /// Waits for the next PDU, command, channel answer or deadline and handles it, then what
    /// it led to.
    async fn step(
        &mut self,
        active: &mut Active,
        cx: &mut Context,
        frames: &mut FramePacer,
    ) -> Result<(), Ended> {
        let resize_due = cx.negotiator.deadline();
        let frame_due = frames.due;
        let outputs = tokio::select! {
            () = cx.close.cancelled() => {
                active.shutdown().await;
                return Err(Ended::Closed);
            }
            frame = active.reader.read_pdu() => match frame {
                Ok((action, payload)) => self.on_pdu(active, action, &payload),
                Err(err) => Err(Ended::Lost(RdpError::Io(err.to_string()))),
            },
            command = cx.commands.recv() => self.on_command(active, cx, command),
            // Answers of the smart card threads.
            replies = self.channels.smartcard_replies() => {
                let frame = self.channels.smartcard(replies, &active.stage).map_err(Ended::Lost)?;
                Ok(responses(frame))
            }
            // WebAuthn answers that completed after the user's answer or the authenticator.
            output = next_webauthn(&mut self.webauthn) => Ok(active.on_webauthn(cx, output).await),
            () = sleep_until(resize_due), if resize_due.is_some() => active.on_resize_due(cx),
            () = sleep_until(frame_due), if frame_due.is_some() => {
                frames.send_due(cx);
                Ok(Vec::new())
            }
        }?;
        if let Some((width, height)) = active.resized() {
            self.resize_framebuffer(width, height)
                .map_err(Ended::Lost)?;
            cx.emit(desktop_event(width, height, &cx.negotiator)).await;
        }
        let mut drew = false;
        for output in outputs {
            drew |= self.on_output(active, cx, output).await?;
        }
        self.pump_channels(active, cx).await?;
        self.on_display_control(active, cx).await?;
        if drew {
            if !cx.shown {
                self.route.drew();
            }
            cx.shown = true;
            frames.drew(cx);
        }
        Ok(())
    }

    /// A PDU from the server, through the channels that watch it into the active stage.
    fn on_pdu(&mut self, active: &mut Active, action: Action, payload: &[u8]) -> Handled {
        let optional = self
            .channels
            .inspect(action, payload)
            .map_err(Ended::Lost)?;
        let received_at = active.reader.last_read_at();
        match active
            .stage
            .process(&mut active.image, action, payload, received_at)
        {
            Err(_) if is_short_deactivate_all(payload) => {
                Ok(vec![ActiveStageOutput::DeactivateAll])
            }
            // A clipboard or drive fault costs that message, not the session.
            Err(err) if optional.is_some() => {
                tracing::warn!(channel = ?optional, error = %err, "RDP channel message dropped");
                Ok(Vec::new())
            }
            Err(err) => Err(self.stage_failed(active, err)),
            // Pipeline data arrives over a dynamic channel, which is carried by X.224 only.
            Ok(mut outputs) if matches!(action, Action::X224) => {
                outputs.extend(active.composite_pipeline().map_err(session_lost)?);
                Ok(outputs)
            }
            Ok(outputs) => Ok(outputs),
        }
    }

    /// How the session ends after the active stage failed on a PDU with `err`: a graphics
    /// pipeline that refused a message is told apart, and the session's later connections go
    /// without the pipeline.
    fn stage_failed(&mut self, active: &Active, err: ironrdp_session::SessionError) -> Ended {
        let Some(reason) = active.pipeline_failure() else {
            return session_lost(err);
        };
        tracing::warn!(%reason, "the graphics pipeline failed; the session reconnects without it");
        self.graphics.pipeline_failed(&reason);
        Ended::Lost(RdpError::GraphicsPipeline(reason))
    }

    /// A command of the session's owner; `None` when nobody holds the session any more.
    fn on_command(
        &mut self,
        active: &mut Active,
        cx: &mut Context,
        command: Option<Command>,
    ) -> Handled {
        match command {
            Some(Command::Input(events)) => {
                let events = multimonitor::to_server(events, self.origin);
                let events = InputEncoder::encode(&events);
                active
                    .stage
                    .process_fastpath_input(&mut active.image, &events)
                    .map_err(session_lost)
            }
            Some(Command::Display(request)) => {
                cx.negotiator.request(request, Instant::now());
                Ok(Vec::new())
            }
            Some(Command::Clipboard(command)) => {
                let frame = self
                    .channels
                    .clipboard(command, &mut active.stage)
                    .map_err(Ended::Lost)?;
                Ok(responses(frame))
            }
            None => Err(Ended::Closed),
        }
    }

    /// Carries out one output of the active stage; true when it drew on the desktop.
    async fn on_output(
        &mut self,
        active: &mut Active,
        cx: &mut Context,
        output: ActiveStageOutput,
    ) -> Result<bool, Ended> {
        self.config.resume.observe(&output);
        match output {
            ActiveStageOutput::ResponseFrame(frame) => active.write(&frame).await?,
            ActiveStageOutput::GraphicsUpdate(region) => {
                self.copy_region(&active.image, &region)
                    .map_err(Ended::Lost)?;
                return Ok(true);
            }
            ActiveStageOutput::PointerDefault => cx.emit(RdpEvent::Cursor(None)).await,
            ActiveStageOutput::PointerHidden => {
                cx.emit(RdpEvent::Cursor(Some(CursorImage::hidden()))).await;
            }
            ActiveStageOutput::PointerBitmap(pointer) => {
                if let Some(cursor) = cursor_image(&pointer) {
                    cx.emit(RdpEvent::Cursor(Some(cursor))).await;
                }
            }
            ActiveStageOutput::DeactivateAll => match self.reactivate(active).await {
                Ok(Reactivated::Redirected(pdu)) => return Err(self.redirected(&pdu)),
                Ok(Reactivated::Desktop(width, height, early)) => {
                    cx.emit(desktop_event(width, height, &cx.negotiator)).await;
                    self.replay(active, &early).map_err(Ended::Lost)?;
                    return Ok(true);
                }
                Err(err) => return Err(Ended::Lost(err)),
            },
            ActiveStageOutput::Terminate(reason) => {
                return Err(Ended::Terminated(reason.description()));
            }
            ActiveStageOutput::ServerRedirection(pdu) => return Err(self.redirected(&pdu)),
            ActiveStageOutput::PointerPosition { .. }
            | ActiveStageOutput::MultitransportRequest(_)
            | ActiveStageOutput::AutoDetect(_) => {}
            // The layout asked for stays the one shown; a server that picks another
            // desktop size leaves the part of a monitor it does not cover black.
            ActiveStageOutput::MonitorLayout(monitors) => {
                multimonitor::log_server_layout(&monitors);
            }
            // The cookie is kept by `config.resume` above. Never logged with their content
            // (session info carries secrets).
            ActiveStageOutput::SaveSessionInfo { .. }
            | ActiveStageOutput::SessionId(_)
            | ActiveStageOutput::LogonErrors(_)
            | ActiveStageOutput::AutoReconnectCookie(_)
            | ActiveStageOutput::AutoReconnectFailed
            | ActiveStageOutput::WindowingOrders(_)
            | ActiveStageOutput::WindowSurfaceUpdates(_)
            | ActiveStageOutput::KeyboardIndicators(_)
            | ActiveStageOutput::KeyboardImeStatus(_)
            | ActiveStageOutput::PlaySound(_)
            | ActiveStageOutput::ServerStatus(_) => {
                tracing::trace!("RDP session output ignored");
            }
        }
        Ok(false)
    }

    /// Sends what the clipboard channel has queued and reports its events.
    async fn pump_channels(&mut self, active: &mut Active, cx: &Context) -> Result<(), Ended> {
        let (frame, events) = self.channels.pump(&mut active.stage).map_err(Ended::Lost)?;
        if let Some(frame) = frame {
            active.write(&frame).await?;
        }
        for event in events {
            cx.emit(event).await;
        }
        Ok(())
    }

    /// Once the server's display control capabilities arrived, the desktop follows the
    /// widgets' size from then on.
    async fn on_display_control(&self, active: &mut Active, cx: &mut Context) -> Result<(), Ended> {
        if cx.negotiator.is_dynamic() || !active.display_control.load(Ordering::Acquire) {
            return Ok(());
        }
        cx.negotiator.set_dynamic();
        // A multi-monitor session switches to its layout now, unless it
        // announced the monitors at connect time (see multimonitor).
        let scale_override = cx.negotiator.scale_override();
        if let Some(monitors) = &self.config.monitors
            && !active.monitors_announced
        {
            active
                .send_monitor_layout(monitors, scale_override)
                .await
                .map_err(Ended::Lost)?;
        }
        let (width, height) = (active.image.width(), active.image.height());
        cx.emit(desktop_event(width, height, &cx.negotiator)).await;
        Ok(())
    }
}

impl Driver for RdpDriver {
    async fn connect(&mut self, cx: &mut Context) -> Result<(), RdpError> {
        self.establish(cx).await
    }

    async fn run(&mut self, cx: &mut Context) -> Ended {
        let Some(mut active) = self.active.take() else {
            return Ended::Lost(RdpError::Protocol("not connected".into()));
        };
        let ended = self.active_loop(&mut active, cx).await;
        // A lost link reconnects to the saved server; only a redirect goes elsewhere.
        if !matches!(ended, Ended::Redirected(_)) {
            self.route.clear();
        }
        // A WebAuthn ceremony belongs to the connection that carried it.
        if let Some(event) = self.webauthn.as_mut().and_then(WebAuthnHub::cancel_all) {
            cx.emit(event).await;
        }
        ended
    }

    fn retarget(&mut self, target: RetryTarget) {
        self.config.host = target.host;
        self.config.port = target.port;
        self.config.security = target.security;
        self.dialer = target.dialer;
        self.route.clear();
        // The cookie belongs to a session on the server it came from.
        self.config.resume.clear();
    }

    fn redirect(&mut self, hop: RedirectHop) {
        self.route.pending = Some(hop);
    }
}

/// Whether `frame` is a Server Deactivate All PDU cut down to its 6-byte share control header
/// (no share id), as xrdp sends it. IronRDP refuses to decode it; FreeRDP and mstsc accept it.
fn is_short_deactivate_all(frame: &[u8]) -> bool {
    /// `PDUTYPE_DEACTIVATEALLPDU` in the low bits of `pduType` (MS-RDPBCGR 2.2.8.1.1.1.1).
    const DEACTIVATE_ALL: u16 = 0x6;
    let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
        return false;
    };
    match indication.user_data {
        [_, _, low, high, _, _] => u16::from_le_bytes([*low, *high]) & 0x0F == DEACTIVATE_ALL,
        _ => false,
    }
}

/// Whether `frame` is a slow-path graphics or pointer update (Share Data on the IO channel).
fn is_slow_path_update(frame: &[u8]) -> bool {
    let Ok(indication) = ironrdp_pdu::mcs::decode_send_data_indication(frame) else {
        return false;
    };
    matches!(
        indication.decode_user_data::<ShareControlHeader>(),
        Ok(ShareControlHeader {
            share_control_pdu: ShareControlPdu::Data(ShareDataHeader {
                share_data_pdu: ShareDataPdu::Update(_) | ShareDataPdu::Pointer(_),
                ..
            }),
            ..
        })
    )
}

/// `single_sequence_step_read` for the reactivation sequence, keeping slow-path updates in
/// `early` for [`RdpDriver::replay`]: xrdp sends them before its Synchronize PDU when it applies
/// a multi-monitor layout, and the connector's finalization refuses them.
async fn reactivation_step(
    reader: &mut Reader,
    sequence: &mut dyn Sequence,
    buf: &mut WriteBuf,
    early: &mut Vec<Vec<u8>>,
) -> ConnectorResult<Written> {
    loop {
        buf.clear();
        let Some(hint) = sequence.next_pdu_hint() else {
            return sequence.step_no_input(buf);
        };
        let pdu = reader
            .read_by_hint(hint)
            .await
            .map_err(|e| ironrdp_connector::custom_err!("read frame by hint", e))?;
        // Checked before stepping: a refused frame leaves the sequence consumed, and an update
        // is never part of the activation sequence itself.
        if !is_slow_path_update(&pdu) {
            return sequence.step(&pdu, reader.last_read_at(), buf);
        }
        early.push(pdu.to_vec());
    }
}

/// The next WebAuthn answer or event; never resolves when WebAuthn is off.
async fn next_webauthn(hub: &mut Option<WebAuthnHub>) -> WebAuthnOutput {
    match hub {
        Some(hub) => hub.next().await,
        None => std::future::pending().await,
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

fn desktop_event(width: u16, height: u16, negotiator: &ResizeNegotiator) -> RdpEvent {
    RdpEvent::Desktop {
        width: u32::from(width),
        height: u32::from(height),
        scale: negotiator.negotiated_scale(),
    }
}

/// What one wake-up of the active loop asks the stage to carry out, or how the session ended.
type Handled = Result<Vec<ActiveStageOutput>, Ended>;

fn session_lost(err: ironrdp_session::SessionError) -> Ended {
    Ended::Lost(RdpError::from_session(&err))
}

/// A channel's answer frame, if any, as stage outputs to send.
fn responses(frame: Option<Vec<u8>>) -> Vec<ActiveStageOutput> {
    frame
        .map(ActiveStageOutput::ResponseFrame)
        .into_iter()
        .collect()
}

impl Active {
    /// Sends `frame` to the server.
    async fn write(&mut self, frame: &[u8]) -> Result<(), Ended> {
        self.writer
            .write_all(frame)
            .await
            .map_err(|err| Ended::Lost(RdpError::Io(err.to_string())))
    }

    /// A WebAuthn answer to send, or an event for the owner.
    async fn on_webauthn(
        &mut self,
        cx: &Context,
        output: WebAuthnOutput,
    ) -> Vec<ActiveStageOutput> {
        match output {
            WebAuthnOutput::Response {
                channel_id,
                response,
            } => responses(webauthn::response_frame(
                &mut self.stage,
                channel_id,
                response,
            )),
            WebAuthnOutput::Event(event) => {
                cx.emit(event).await;
                Vec::new()
            }
        }
    }

    /// The debounced desktop layout the widgets asked for is due.
    fn on_resize_due(&mut self, cx: &mut Context) -> Handled {
        match cx.negotiator.take_due(Instant::now()) {
            Some(layout) => self.encode_layout(layout).map_err(session_lost),
            None => Ok(Vec::new()),
        }
    }

    /// Paints what the graphics pipeline decoded in the PDU just processed into the session
    /// image, as a graphics update; nothing without a pipeline or when nothing changed.
    fn composite_pipeline(&mut self) -> ironrdp_session::SessionResult<Option<ActiveStageOutput>> {
        let Some(mut pipeline) = self.stage.get_dvc_mut::<GuardedPipeline>() else {
            return Ok(None);
        };
        let region = pipeline.processor_mut().composite(&mut self.image)?;
        Ok(region.map(ActiveStageOutput::GraphicsUpdate))
    }

    /// Why the graphics pipeline failed, once it did.
    fn pipeline_failure(&self) -> Option<String> {
        let pipeline = self.stage.get_dvc::<GuardedPipeline>()?;
        pipeline.processor().failure().map(str::to_owned)
    }

    /// The new size of the session image when the graphics pipeline resized it (a
    /// `ResetGraphics` in the PDU just processed), recorded as the framebuffers' size from now
    /// on.
    fn resized(&mut self) -> Option<(u16, u16)> {
        let size = (self.image.width(), self.image.height());
        (size != self.size).then(|| {
            self.size = size;
            size
        })
    }

    /// A monitor layout PDU for `layout` on the display control channel.
    fn encode_layout(
        &mut self,
        layout: DesktopLayout,
    ) -> ironrdp_session::SessionResult<Vec<ActiveStageOutput>> {
        tracing::debug!(?layout, "requesting a new RDP desktop layout");
        match self.stage.encode_resize(
            u32::from(layout.width),
            u32::from(layout.height),
            Some(layout.scale_percent),
            None,
        ) {
            Some(frame) => Ok(vec![ActiveStageOutput::ResponseFrame(frame?)]),
            None => Ok(Vec::new()),
        }
    }

    /// Sends the monitor layout of a multi-monitor session.
    async fn send_monitor_layout(
        &mut self,
        monitors: &MultiMonitor,
        scale_override: Option<u32>,
    ) -> Result<(), RdpError> {
        let layout = monitors.monitor_layout(scale_override)?;
        let Some(frame) = crate::multimonitor::encode(&mut self.stage, &layout) else {
            return Ok(());
        };
        let frame = frame.map_err(|err| RdpError::from_session(&err))?;
        self.writer
            .write_all(&frame)
            .await
            .map_err(|err| RdpError::Io(err.to_string()))
    }

    /// Asks the server to end the session politely, then gives it a moment to answer.
    async fn shutdown(&mut self) {
        if let Ok(outputs) = self.stage.graceful_shutdown() {
            for output in outputs {
                if let ActiveStageOutput::ResponseFrame(frame) = output
                    && self.writer.write_all(&frame).await.is_err()
                {
                    return;
                }
            }
        }
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, async {
            while let Ok((action, payload)) = self.reader.read_pdu().await {
                let received_at = self.reader.last_read_at();
                let Ok(outputs) =
                    self.stage
                        .process(&mut self.image, action, &payload, received_at)
                else {
                    return;
                };
                if outputs
                    .iter()
                    .any(|output| matches!(output, ActiveStageOutput::Terminate(_)))
                {
                    return;
                }
            }
        })
        .await;
    }
}

/// Paces [`RdpEvent::Frame`] to at most [`TARGET_FRAME_RATE`] per second; a frame the UI has
/// no room for is sent again an interval later.
struct FramePacer {
    interval: Duration,
    last: Instant,
    /// When the next frame goes out; `None` while none is waiting.
    due: Option<Instant>,
}

impl FramePacer {
    fn new() -> Self {
        let interval = Duration::from_secs(1) / TARGET_FRAME_RATE;
        Self {
            interval,
            last: Instant::now() - interval,
            due: None,
        }
    }

    /// The waiting frame is due.
    fn send_due(&mut self, cx: &Context) {
        self.due = None;
        self.last = Instant::now();
        if cx.events.try_send(RdpEvent::Frame).is_err() {
            self.due = Some(self.last + self.interval);
        }
    }

    /// The framebuffer changed: a frame now when the interval allows, otherwise once it does.
    fn drew(&mut self, cx: &Context) {
        if self.due.is_some() {
            return;
        }
        let now = Instant::now();
        if now >= self.last + self.interval && cx.events.try_send(RdpEvent::Frame).is_ok() {
            self.last = now;
        } else {
            self.due = Some((self.last + self.interval).max(now));
        }
    }
}

/// A server pointer shape as a display cursor (straight-alpha RGBA, as IronRDP decodes it for
/// the non-software target).
fn cursor_image(pointer: &DecodedPointer) -> Option<CursorImage> {
    CursorImage::new(
        u32::from(pointer.width),
        u32::from(pointer.height),
        (u32::from(pointer.hotspot_x), u32::from(pointer.hotspot_y)),
        pointer.bitmap_data.clone(),
    )
    .inspect_err(|err| tracing::debug!(error = %err, "RDP pointer shape ignored"))
    .ok()
}

#[cfg(test)]
mod tests;
