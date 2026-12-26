//! [`RfbSession`]: one established connection, from the security negotiation to the end of the
//! session loop.

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::pin::pin;
use std::task::Poll;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use super::interleave::{InputQueue, Interleaved};
use super::mailbox::Mailbox;
use super::{
    Command, DrawOp, Events, FramebufferSink, PREFERRED_PIXEL_FORMAT, Reply, SessionEvent,
    SessionInfo, SessionOptions,
};
use crate::client::{RfbClient, ServerMessage};
use crate::decoder::{COPY_RECT_ENCODING, CopyRectSource, DecodedRectangle, DecoderRegistry};
use crate::decoders::common::PixelCodec;
use crate::decoders::{HEXTILE_ENCODING, TIGHT_ENCODING, TIGHT_PNG_ENCODING, ZRLE_ENCODING};
use crate::error::RfbError;
use crate::messages;
use crate::multimonitor::ExtendedDesktopSize;
use crate::pixel_format::PixelFormat;
use crate::pseudo::continuous_updates::{EnableContinuousUpdates, UpdateMode};
use crate::pseudo::cursor::CursorImage;
use crate::pseudo::extended_clipboard::{
    ClipboardFormat, ClipboardFormats, ClipboardItem, ExtendedClipboardMessage,
};
use crate::pseudo::qemu_key_event::QemuExtendedKeyEvent;
use crate::pseudo::{PseudoRectangle, ServerFeatures};
use crate::security::{SecureStream, SecurityNegotiator};

/// Most encoded input, in bytes, that waits while a server message is half read. More pointer
/// events and key presses are dropped.
pub(super) const INPUT_LIMIT: usize = 64 * 1024;

/// The same for key releases, which get more room so that no key stays down.
const RELEASE_LIMIT: usize = 2 * INPUT_LIMIT;

/// Most other commands that wait while a server message is half read. More are dropped.
pub(super) const DEFERRED_LIMIT: usize = 256;

/// Why [`RfbSession::run`] returned without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// [`SessionHandle::close`].
    Closed,
    /// Every handle or the event receiver was dropped.
    OwnerGone,
}

/// One established RFB connection. See [`crate::session`].
pub struct RfbSession<S> {
    client: RfbClient<BufReader<Interleaved<SecureStream<S>>>>,
    /// Client messages that go out while `client` reads a server message.
    input: InputQueue,
    format: PixelFormat,
    codec: PixelCodec,
    width: u16,
    height: u16,
    info: SessionInfo,
    view_only: bool,
    mode: UpdateMode,
    features: ServerFeatures,
    /// Local text announced with `Notify`, provided on `Request`.
    offered: Option<String>,
    /// The caller waiting for the server's `Provide`.
    waiting: Option<Reply<String>>,
}

impl<S> fmt::Debug for RfbSession<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RfbSession")
            .field("info", &self.info)
            .field("view_only", &self.view_only)
            .finish_non_exhaustive()
    }
}

impl<S> RfbSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Negotiates security over `stream`, initialises the session and asks for the first full
    /// update.
    pub async fn establish(
        stream: S,
        negotiator: &SecurityNegotiator,
        options: &SessionOptions,
    ) -> Result<Self, RfbError> {
        let negotiated = negotiator.negotiate(stream).await?;
        let state = negotiated.session();
        let security = negotiated.security();
        let identity = negotiated.identity().cloned();
        let input = InputQueue::default();
        let mut client = negotiated
            .into_client()
            .with_decoder_registry(DecoderRegistry::with_extended())
            .map_stream(|stream| BufReader::new(Interleaved::new(stream, input.clone())));
        let init = client.init(options.shared).await?;
        client.set_pixel_format(&PREFERRED_PIXEL_FORMAT).await?;
        client.set_encodings(&options.encodings()).await?;
        client
            .request_framebuffer_update(
                false,
                0,
                0,
                init.framebuffer_width,
                init.framebuffer_height,
            )
            .await?;
        client.stream_mut().flush().await?;
        let info = SessionInfo {
            name: init.name,
            width: init.framebuffer_width,
            height: init.framebuffer_height,
            state,
            security,
            identity,
        };
        Ok(Self {
            client,
            input,
            format: PREFERRED_PIXEL_FORMAT,
            codec: PixelCodec::new(&PREFERRED_PIXEL_FORMAT)?,
            width: info.width,
            height: info.height,
            info,
            view_only: options.view_only,
            mode: UpdateMode::Polling,
            features: ServerFeatures::default(),
            offered: None,
            waiting: None,
        })
    }

    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    /// Runs until the owner closes the session or the connection fails.
    pub(super) async fn run(
        mut self,
        sink: &mut dyn FramebufferSink,
        commands: &mut mpsc::Receiver<Command>,
        events: &Events,
    ) -> Result<Ended, RfbError> {
        let initial = [DrawOp::Resize {
            width: self.width,
            height: self.height,
        }];
        sink.apply(&initial).map_err(RfbError::Protocol)?;
        loop {
            self.client.stream_mut().flush().await?;
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else {
                        return Ok(Ended::OwnerGone);
                    };
                    if self.command(command).await? {
                        return Ok(Ended::Closed);
                    }
                }
                ready = readable(self.client.stream_mut()) => {
                    ready?;
                    let mut deferred = VecDeque::new();
                    let message = match self.read_message(commands, &mut deferred).await? {
                        Ok(message) => message,
                        Err(ended) => return Ok(ended),
                    };
                    if !self.message(message, sink, events).await? {
                        return Ok(Ended::OwnerGone);
                    }
                    for command in deferred {
                        self.command(command).await?;
                    }
                }
            }
        }
    }

    /// Reads the server message that has begun, however long the server takes over it. Meanwhile
    /// input and small clipboard texts go out, view-only applies and a close ends the session;
    /// what else the owner asks for waits in `deferred`.
    ///
    /// The place in the message is kept in the read alone, so the read is only ever dropped
    /// together with the connection.
    async fn read_message(
        &mut self,
        commands: &mut mpsc::Receiver<Command>,
        deferred: &mut VecDeque<Command>,
    ) -> Result<Result<ServerMessage, Ended>, RfbError> {
        let size = (self.width, self.height);
        let mut read = pin!(self.client.read_server_message(&self.format));
        // A message that arrived whole is handled before any command.
        if let Poll::Ready(message) = poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await {
            return message.map(Ok);
        }
        let mut dropped = false;
        loop {
            let command = tokio::select! {
                message = &mut read => {
                    // What still waits goes out before anything the session writes next.
                    self.input.commit();
                    return message.map(Ok);
                }
                command = commands.recv() => command,
            };
            let Some(command) = command else {
                return Ok(Err(Ended::OwnerGone));
            };
            let Some(command) = admit(command, self.view_only) else {
                continue;
            };
            let waiting = match command {
                Command::Key {
                    down,
                    keysym,
                    keycode,
                } => {
                    let event = key_event(self.features, down, keysym, keycode).await?;
                    let limit = if down { INPUT_LIMIT } else { RELEASE_LIMIT };
                    self.input.push(&event, limit)
                }
                Command::Pointer { buttons, x, y } => {
                    let event = pointer_event(size, buttons, x, y).await?;
                    self.input.push(&event, INPUT_LIMIT)
                }
                Command::ViewOnly(view_only) => {
                    self.view_only = view_only;
                    true
                }
                Command::Close => {
                    // Input from just before, such as the release of a held key, still leaves if
                    // the link takes it at once.
                    poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx).is_ready())).await;
                    return Ok(Err(Ended::Closed));
                }
                Command::SendClipboard(text, reply) => {
                    replace_copies(deferred);
                    // Ahead of the keys typed after it, so that they paste this text.
                    let offer = clipboard_offer(self.features, &text).await?;
                    if self.input.push(&offer, INPUT_LIMIT) {
                        if self.features.extended_clipboard() {
                            self.offered = Some(text);
                        }
                        let _ = reply.send(Ok(()));
                        true
                    } else {
                        defer(deferred, Command::SendClipboard(text, reply))
                    }
                }
                command => defer(deferred, command),
            };
            if !waiting && !std::mem::replace(&mut dropped, true) {
                tracing::debug!("VNC input dropped: the server stalls in the middle of a message");
            }
        }
    }

    /// Handles one command; true when it closes the session.
    async fn command(&mut self, command: Command) -> Result<bool, RfbError> {
        let Some(command) = admit(command, self.view_only) else {
            return Ok(false);
        };
        match command {
            Command::Key {
                down,
                keysym,
                keycode,
            } => {
                let event = key_event(self.features, down, keysym, keycode).await?;
                self.client.stream_mut().write_all(&event).await?;
            }
            Command::Pointer { buttons, x, y } => {
                let event = pointer_event((self.width, self.height), buttons, x, y).await?;
                self.client.stream_mut().write_all(&event).await?;
            }
            Command::SetDesktopSize(request) => {
                if self.client.features().extended_desktop_size() {
                    self.client
                        .stream_mut()
                        .write_all(&request.to_bytes())
                        .await?;
                } else {
                    tracing::debug!("SetDesktopSize dropped: the server sent no screen layout");
                }
            }
            Command::ViewOnly(view_only) => self.view_only = view_only,
            Command::SendClipboard(text, reply) => {
                let offer = clipboard_offer(self.features, &text).await?;
                self.client.stream_mut().write_all(&offer).await?;
                if self.features.extended_clipboard() {
                    self.offered = Some(text);
                }
                let _ = reply.send(Ok(()));
            }
            Command::RequestClipboard(reply) => {
                if self.extended_clipboard() {
                    // A newer request replaces an unanswered one (its caller sees an error).
                    self.waiting = Some(reply);
                    self.client
                        .send_extended_clipboard(&ExtendedClipboardMessage::Request(
                            ClipboardFormats::text(),
                        ))
                        .await?;
                } else {
                    let _ = reply.send(Err(
                        "the server pushes its clipboard as cut text; there is nothing to request"
                            .to_owned(),
                    ));
                }
            }
            Command::Refresh => {
                self.client
                    .request_framebuffer_update(false, 0, 0, self.width, self.height)
                    .await?;
            }
            Command::Close => return Ok(true),
        }
        Ok(false)
    }

    fn extended_clipboard(&self) -> bool {
        self.client.features().extended_clipboard()
    }

    /// Handles one server message; false when the owner is gone.
    async fn message(
        &mut self,
        message: ServerMessage,
        sink: &mut dyn FramebufferSink,
        events: &Events,
    ) -> Result<bool, RfbError> {
        let mut alive = true;
        match message {
            ServerMessage::FramebufferUpdate(rectangles) => {
                let Steps {
                    ops,
                    cursor,
                    resized,
                    layouts,
                } = self.draw_ops(rectangles)?;
                if !ops.is_empty() {
                    sink.apply(&ops).map_err(RfbError::Protocol)?;
                    alive &= events.redraw();
                }
                if let Some(cursor) = cursor {
                    alive &= events.post(|mailbox| mailbox.put_cursor(cursor));
                }
                for layout in layouts {
                    alive &= events.post(|mailbox| mailbox.put_layout(layout));
                }
                if resized {
                    self.after_resize().await?;
                } else if self.mode == UpdateMode::Polling {
                    self.mode = self
                        .client
                        .request_updates(0, 0, self.width, self.height)
                        .await?;
                }
            }
            ServerMessage::EndOfContinuousUpdates => {
                self.mode = self
                    .client
                    .request_updates(0, 0, self.width, self.height)
                    .await?;
            }
            ServerMessage::Bell => alive &= events.post(Mailbox::put_bell),
            ServerMessage::ServerCutText(bytes) => {
                let text = bytes.iter().map(|byte| char::from(*byte)).collect();
                alive &= events.post(|mailbox| mailbox.put_clipboard_text(text));
            }
            ServerMessage::ExtendedClipboard(message) => {
                alive &= self.clipboard(message, events).await?;
            }
            ServerMessage::Fence(_) => {}
        }
        let features = self.client.features();
        if features != self.features {
            self.features = features;
            alive &= events.send(SessionEvent::Features(features));
        }
        Ok(alive)
    }

    async fn clipboard(
        &mut self,
        message: ExtendedClipboardMessage,
        events: &Events,
    ) -> Result<bool, RfbError> {
        match message {
            ExtendedClipboardMessage::Caps { .. } => {
                // Every size 0: the server announces with Notify and sends only what we ask.
                let caps = ExtendedClipboardMessage::Caps {
                    formats: ClipboardFormats::text(),
                    max_sizes: vec![0],
                };
                self.client.send_extended_clipboard(&caps).await?;
            }
            ExtendedClipboardMessage::Notify(formats) => {
                if formats.contains(ClipboardFormat::Text) {
                    return Ok(events.post(Mailbox::put_offer));
                }
            }
            ExtendedClipboardMessage::Request(formats) => {
                if let (true, Some(text)) = (formats.contains(ClipboardFormat::Text), &self.offered)
                    && !self.view_only
                {
                    let provide =
                        ExtendedClipboardMessage::Provide(vec![ClipboardItem::from_text(text)]);
                    self.client.send_extended_clipboard(&provide).await?;
                }
            }
            ExtendedClipboardMessage::Peek => {
                let formats = if self.offered.is_some() && !self.view_only {
                    ClipboardFormats::text()
                } else {
                    ClipboardFormats::default()
                };
                self.client
                    .send_extended_clipboard(&ExtendedClipboardMessage::Notify(formats))
                    .await?;
            }
            ExtendedClipboardMessage::Provide(items) => {
                let Some(text) = items.iter().find_map(ClipboardItem::text) else {
                    return Ok(true);
                };
                match self.waiting.take() {
                    // The answer to a request whose caller gave up (timeout, abort) is dropped.
                    Some(reply) => {
                        let _ = reply.send(Ok(text));
                    }
                    None => return Ok(events.post(|mailbox| mailbox.put_clipboard_text(text))),
                }
            }
        }
        Ok(true)
    }

    /// The drawing steps of one update, the newest cursor shape, whether it resized and the
    /// screen layouts it carried.
    fn draw_ops(&mut self, rectangles: Vec<DecodedRectangle>) -> Result<Steps, RfbError> {
        let mut ops = Vec::with_capacity(rectangles.len());
        let mut cursor = None;
        let mut resized = false;
        let mut layouts = Vec::new();
        for rectangle in rectangles {
            let header = rectangle.header;
            match header.encoding {
                COPY_RECT_ENCODING => {
                    let source = CopyRectSource::from_payload(&rectangle.data)?;
                    ops.push(DrawOp::Copy {
                        src_x: source.src_x,
                        src_y: source.src_y,
                        x: header.x,
                        y: header.y,
                        width: header.width,
                        height: header.height,
                    });
                }
                encoding if is_pixel_encoding(encoding) => ops.push(DrawOp::Pixels {
                    x: header.x,
                    y: header.y,
                    width: header.width,
                    height: header.height,
                    encoding,
                    rgba: self.rgba(rectangle.data)?,
                }),
                _ => match PseudoRectangle::from_rectangle(&rectangle)? {
                    Some(PseudoRectangle::Cursor(image)) => cursor = Some(image),
                    Some(PseudoRectangle::DesktopSize(size)) => {
                        self.width = size.width;
                        self.height = size.height;
                        resized = true;
                        ops.push(DrawOp::Resize {
                            width: size.width,
                            height: size.height,
                        });
                    }
                    Some(PseudoRectangle::ExtendedDesktopSize(layout)) => {
                        let size = (layout.layout.width(), layout.layout.height());
                        // A refusal's fields are undefined; a same-size layout keeps the pixels.
                        if !layout.is_refusal() && size != (self.width, self.height) {
                            (self.width, self.height) = size;
                            resized = true;
                            ops.push(DrawOp::Resize {
                                width: size.0,
                                height: size.1,
                            });
                        }
                        layouts.push(layout);
                    }
                    // Extension markers (Fence, ContinuousUpdates, QEMU keys): features only.
                    None => {}
                },
            }
        }
        Ok(Steps {
            ops,
            cursor,
            resized,
            layouts,
        })
    }

    /// Converts decoded pixels in the negotiated format to opaque RGBA8, in place for the
    /// preferred format.
    fn rgba(&self, mut data: Vec<u8>) -> Result<Vec<u8>, RfbError> {
        if self.format == PREFERRED_PIXEL_FORMAT {
            for pixel in data.as_chunks_mut::<4>().0 {
                pixel[3] = 255;
            }
            return Ok(data);
        }
        let bytes = self.codec.bytes_per_pixel();
        let mut rgba = Vec::with_capacity(data.len() / bytes * 4);
        for pixel in data.chunks_exact(bytes) {
            let (r, g, b) = self.codec.unpack_rgb(pixel)?;
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        Ok(rgba)
    }

    /// After a resize: a full refresh of the new area, and ContinuousUpdates re-aimed at it.
    async fn after_resize(&mut self) -> Result<(), RfbError> {
        let (width, height) = (self.width, self.height);
        if self.mode == UpdateMode::Continuous {
            let enable = EnableContinuousUpdates {
                enable: true,
                x: 0,
                y: 0,
                width,
                height,
            };
            self.client
                .stream_mut()
                .write_all(&enable.to_bytes())
                .await?;
        }
        self.client
            .request_framebuffer_update(false, 0, 0, width, height)
            .await
    }
}

/// Applies the view-only rule: refuses a command that would act on the server.
fn admit(command: Command, view_only: bool) -> Option<Command> {
    match command {
        Command::Key { .. } | Command::Pointer { .. } | Command::SetDesktopSize(_) if view_only => {
            None
        }
        Command::SendClipboard(_, reply) if view_only => {
            let _ = reply.send(Err("view-only sessions send no clipboard".to_owned()));
            None
        }
        command => Some(command),
    }
}

/// Drops the copies that wait in `deferred` because a newer one is here: sent after it, an older
/// text would be the one the server keeps.
fn replace_copies(deferred: &mut VecDeque<Command>) {
    let waiting = std::mem::take(deferred);
    deferred.extend(waiting.into_iter().filter_map(|command| match command {
        Command::SendClipboard(_, reply) => {
            let _ = reply.send(Err("a newer copy replaced this one".to_owned()));
            None
        }
        command => Some(command),
    }));
}

/// Keeps `command` for later; false when too many wait already.
fn defer(deferred: &mut VecDeque<Command>, command: Command) -> bool {
    let fits = deferred.len() < DEFERRED_LIMIT;
    if fits {
        deferred.push_back(command);
    }
    fits
}

/// The message for a key transition: QEMU's extended one when the hardware code is known and the
/// server confirmed support.
async fn key_event(
    features: ServerFeatures,
    down: bool,
    keysym: u32,
    keycode: Option<u32>,
) -> Result<Vec<u8>, RfbError> {
    if let (true, Some(keycode)) = (features.qemu_key_event(), keycode) {
        let event = QemuExtendedKeyEvent {
            down,
            keysym,
            keycode,
        };
        return Ok(event.to_bytes().to_vec());
    }
    let mut bytes = Vec::new();
    messages::send_key_event(&mut bytes, down, keysym).await?;
    Ok(bytes)
}

/// The message for a pointer position, moved inside a desktop of `size`.
async fn pointer_event(size: (u16, u16), buttons: u8, x: u16, y: u16) -> Result<Vec<u8>, RfbError> {
    let x = x.min(size.0.saturating_sub(1));
    let y = y.min(size.1.saturating_sub(1));
    let mut bytes = Vec::new();
    messages::send_pointer_event(&mut bytes, buttons, x, y).await?;
    Ok(bytes)
}

/// The message that announces local text (Extended Clipboard) or carries it (legacy cut text).
async fn clipboard_offer(features: ServerFeatures, text: &str) -> Result<Vec<u8>, RfbError> {
    let mut bytes = Vec::new();
    if features.extended_clipboard() {
        ExtendedClipboardMessage::Notify(ClipboardFormats::text())
            .send(&mut bytes)
            .await?;
    } else {
        messages::send_client_cut_text(&mut bytes, &latin1(text)).await?;
    }
    Ok(bytes)
}

/// What one `FramebufferUpdate` asks of the sink and the owner.
struct Steps {
    ops: Vec<DrawOp>,
    cursor: Option<CursorImage>,
    resized: bool,
    layouts: Vec<ExtendedDesktopSize>,
}

fn is_pixel_encoding(encoding: i32) -> bool {
    matches!(
        encoding,
        crate::decoder::RAW_ENCODING
            | HEXTILE_ENCODING
            | TIGHT_ENCODING
            | ZRLE_ENCODING
            | TIGHT_PNG_ENCODING
    )
}

/// Waits until at least one byte is buffered, without consuming it (cancel-safe).
async fn readable<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<(), RfbError> {
    if reader.fill_buf().await?.is_empty() {
        return Err(RfbError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
    }
    Ok(())
}

/// Legacy cut text is ISO 8859-1: characters outside it become `?`.
pub(super) fn latin1(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}
