//! Multi-head screen layouts (7-6): the ExtendedDesktopSize pseudo-encoding (-308) and the
//! SetDesktopSize client message (251), from rfbproto's "Screen Model".
//!
//! RFB keeps one framebuffer however many screens there are; a layout only says which parts
//! of it are heads ("viewports into the framebuffer"). Servers such as TigerVNC and wayvnc
//! report real heads; x11vnc-style servers report one screen covering everything (or do not
//! speak ExtendedDesktopSize at all), and a client that wants per-monitor windows has to infer
//! the split itself ([`ScreenLayout::inferred_columns`]).
//!
//! # Untrusted input
//!
//! A server layout is parsed by [`ExtendedDesktopSize::parse`] (also the fuzz entry): the
//! screen count is a `u8` on the wire, so at most [`MAX_SCREENS`] screens (4080 bytes) are
//! read, and every screen is clipped to the framebuffer (the spec requires screens to be
//! inside it) with empty ones dropped, so later cropping can never index outside the pixels.
//!
//! # Size ceiling for requests
//!
//! RFB allows 65535 pixels per side, but this client keeps the whole desktop in one RGBA
//! framebuffer and one GPU texture, both capped at 8192 per side (`transitus-display`'s
//! `MAX_DIMENSION`, wgpu's default `max_texture_dimension_2d`). A larger desktop the server
//! accepted would end the session when the framebuffer refuses the resize, so
//! [`SetDesktopSize::new`] refuses a layout above [`MAX_DESKTOP_SIDE`] on either axis before
//! anything is sent.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::decoder::{BoxFuture, DecodedRectangle, RectangleHeader, RfbDecoder};
use crate::encodings::PseudoEncoding;
use crate::error::RfbError;
use crate::pixel_format::PixelFormat;

/// Wire value of the ExtendedDesktopSize pseudo-encoding.
pub const EXTENDED_DESKTOP_SIZE_ENCODING: i32 = -308;
/// Message type of the SetDesktopSize client message.
pub const SET_DESKTOP_SIZE_MESSAGE: u8 = 251;
/// Most screens a layout can carry (the count is one byte on the wire).
pub const MAX_SCREENS: usize = u8::MAX as usize;
/// Largest desktop side this client asks for; see the module docs.
pub const MAX_DESKTOP_SIDE: u16 = 8192;
/// Bytes of one `SCREEN` structure.
const SCREEN_LEN: usize = 16;

/// One head: a rectangle of the framebuffer with an id the server and client keep stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Screen {
    pub id: u32,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    /// Unused by the spec so far; preserved as received.
    pub flags: u32,
}

impl Screen {
    pub fn right(&self) -> u32 {
        u32::from(self.x) + u32::from(self.width)
    }

    pub fn bottom(&self) -> u32 {
        u32::from(self.y) + u32::from(self.height)
    }

    fn is_empty(&self) -> bool {
        self.width == 0 || self.height == 0
    }

    fn read(bytes: &[u8; SCREEN_LEN]) -> Self {
        let u16_at = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        let u32_at =
            |i: usize| u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        Self {
            id: u32_at(0),
            x: u16_at(4),
            y: u16_at(6),
            width: u16_at(8),
            height: u16_at(10),
            flags: u32_at(12),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        for value in [self.x, self.y, self.width, self.height] {
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.extend_from_slice(&self.flags.to_be_bytes());
    }

    /// This screen cut to a `width` x `height` framebuffer; `None` when nothing is left.
    fn clipped(mut self, width: u16, height: u16) -> Option<Self> {
        let right = self.right().min(u32::from(width));
        let bottom = self.bottom().min(u32::from(height));
        self.width = u16::try_from(right.saturating_sub(u32::from(self.x))).unwrap_or(0);
        self.height = u16::try_from(bottom.saturating_sub(u32::from(self.y))).unwrap_or(0);
        (!self.is_empty()).then_some(self)
    }
}

/// Why a layout is not acceptable for a SetDesktopSize request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LayoutError {
    #[error(
        "a {width}x{height} desktop is larger than this client supports ({MAX_DESKTOP_SIDE} pixels per side)"
    )]
    TooLarge { width: u32, height: u32 },
    #[error("the desktop size is zero")]
    Empty,
    #[error("a layout needs 1 to {MAX_SCREENS} screens, not {0}")]
    ScreenCount(usize),
    #[error("screen {0} is empty or outside the desktop")]
    ScreenOutside(u32),
    #[error("screen id {0} is used twice")]
    DuplicateId(u32),
}

/// A framebuffer size and the screens in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenLayout {
    width: u16,
    height: u16,
    screens: Vec<Screen>,
}

impl ScreenLayout {
    /// A layout the client builds: every screen non-empty and inside `width` x `height`, ids
    /// unique, 1 to [`MAX_SCREENS`] screens.
    pub fn new(width: u16, height: u16, screens: Vec<Screen>) -> Result<Self, LayoutError> {
        if width == 0 || height == 0 {
            return Err(LayoutError::Empty);
        }
        if screens.is_empty() || screens.len() > MAX_SCREENS {
            return Err(LayoutError::ScreenCount(screens.len()));
        }
        for (index, screen) in screens.iter().enumerate() {
            if screen.is_empty()
                || screen.right() > u32::from(width)
                || screen.bottom() > u32::from(height)
            {
                return Err(LayoutError::ScreenOutside(screen.id));
            }
            if screens[..index].iter().any(|other| other.id == screen.id) {
                return Err(LayoutError::DuplicateId(screen.id));
            }
        }
        Ok(Self {
            width,
            height,
            screens,
        })
    }

    /// One screen (id 0) covering the whole framebuffer, what a basic server implies.
    pub fn single(width: u16, height: u16) -> Self {
        let screen = Screen {
            id: 0,
            x: 0,
            y: 0,
            width,
            height,
            flags: 0,
        };
        Self {
            width,
            height,
            screens: if width == 0 || height == 0 {
                Vec::new()
            } else {
                vec![screen]
            },
        }
    }

    /// A client-inferred split of a single-framebuffer desktop into `count` side-by-side
    /// columns (x11vnc/RealVNC style: one wide framebuffer spanning several server monitors).
    /// The last column takes the remainder. `count` is kept within 1..=width.
    pub fn inferred_columns(width: u16, height: u16, count: usize) -> Self {
        let count = count.clamp(1, usize::from(width.max(1)).min(MAX_SCREENS));
        let columns = u16::try_from(count).unwrap_or(1);
        let step = width / columns;
        let screens = (0..columns)
            .map(|index| Screen {
                id: u32::from(index),
                x: index * step,
                y: 0,
                width: if index + 1 == columns {
                    width - index * step
                } else {
                    step
                },
                height,
                flags: 0,
            })
            .filter(|screen| !screen.is_empty())
            .collect();
        Self {
            width,
            height,
            screens,
        }
    }

    /// How many columns [`Self::inferred_columns`] should use for a desktop without a
    /// server-reported layout: one per 16:9 worth of width, at least 2 (the user asked to
    /// split) and at most 8. A guess, used until the local monitor count is known.
    pub fn inferred_column_count(width: u16, height: u16) -> usize {
        let aspect = f64::from(width) / f64::from(height.max(1));
        let columns = (aspect / (16.0 / 9.0)).round();
        if columns.is_finite() {
            (columns as usize).clamp(2, 8)
        } else {
            2
        }
    }

    pub fn width(&self) -> u16 {
        self.width
    }

    pub fn height(&self) -> u16 {
        self.height
    }

    pub fn screens(&self) -> &[Screen] {
        &self.screens
    }

    /// More than one head.
    pub fn is_multi_head(&self) -> bool {
        self.screens.len() > 1
    }

    /// A server-sent layout: screens clipped to the framebuffer, empty ones dropped.
    fn from_server(width: u16, height: u16, screens: impl Iterator<Item = Screen>) -> Self {
        Self {
            width,
            height,
            screens: screens
                .filter_map(|screen| screen.clipped(width, height))
                .collect(),
        }
    }
}

/// What caused an ExtendedDesktopSize rectangle (its x-position).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutReason {
    /// Changed on the server, or the answer to a full update request. Unknown codes too.
    Server,
    /// The answer to this client's SetDesktopSize.
    ThisClient,
    /// Another client's SetDesktopSize was applied.
    OtherClient,
}

/// The result of this client's SetDesktopSize (the y-position of a [`LayoutReason::ThisClient`]
/// rectangle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutStatus {
    Ok,
    Prohibited,
    OutOfResources,
    InvalidLayout,
    /// The server passed it on (a hypervisor to its guest); a later layout tells the outcome.
    Forwarded,
    Unknown(u16),
}

impl LayoutStatus {
    fn from_wire(code: u16) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Prohibited,
            2 => Self::OutOfResources,
            3 => Self::InvalidLayout,
            4 => Self::Forwarded,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for LayoutStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("accepted"),
            Self::Prohibited => f.write_str("resizing is administratively prohibited"),
            Self::OutOfResources => f.write_str("the server is out of resources"),
            Self::InvalidLayout => f.write_str("the server rejected the screen layout"),
            Self::Forwarded => f.write_str("the request was forwarded"),
            Self::Unknown(code) => write!(f, "the server refused the request (code {code})"),
        }
    }
}

/// A decoded ExtendedDesktopSize rectangle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedDesktopSize {
    pub reason: LayoutReason,
    /// Always [`LayoutStatus::Ok`] unless `reason` is [`LayoutReason::ThisClient`].
    pub status: LayoutStatus,
    /// The framebuffer size and screens; meaningless when [`Self::is_refusal`].
    pub layout: ScreenLayout,
}

impl ExtendedDesktopSize {
    /// Parses one rectangle: `header` (x = reason, y = status, width/height = framebuffer)
    /// and its payload (count, 3 padding bytes, `count` 16-byte screens). The payload must be
    /// exactly that long. Never panics; the fuzz entry point.
    pub fn parse(header: RectangleHeader, payload: &[u8]) -> Result<Self, RfbError> {
        let (&count, rest) = payload
            .split_first()
            .ok_or_else(|| RfbError::Protocol("ExtendedDesktopSize payload is empty".into()))?;
        let screens = rest.get(3..).unwrap_or_default();
        let expected = usize::from(count) * SCREEN_LEN;
        if rest.len() < 3 || screens.len() != expected {
            return Err(RfbError::Protocol(format!(
                "ExtendedDesktopSize with {count} screens needs {} payload bytes, got {}",
                4 + expected,
                payload.len()
            )));
        }
        let reason = match header.x {
            1 => LayoutReason::ThisClient,
            2 => LayoutReason::OtherClient,
            _ => LayoutReason::Server,
        };
        let status = if reason == LayoutReason::ThisClient {
            LayoutStatus::from_wire(header.y)
        } else {
            LayoutStatus::Ok
        };
        let screens = screens.as_chunks::<SCREEN_LEN>().0.iter().map(Screen::read);
        Ok(Self {
            reason,
            status,
            layout: ScreenLayout::from_server(header.width, header.height, screens),
        })
    }

    /// Reads a rectangle decoded by [`ExtendedDesktopSizeEncoding`].
    pub fn from_rectangle(rectangle: &DecodedRectangle) -> Result<Self, RfbError> {
        if rectangle.header.encoding != EXTENDED_DESKTOP_SIZE_ENCODING {
            return Err(RfbError::Protocol(
                "rectangle is not an ExtendedDesktopSize layout".into(),
            ));
        }
        Self::parse(rectangle.header, &rectangle.data)
    }

    /// The server refused this client's request; the layout carries nothing.
    pub fn is_refusal(&self) -> bool {
        self.reason == LayoutReason::ThisClient
            && !matches!(self.status, LayoutStatus::Ok | LayoutStatus::Forwarded)
    }
}

/// Advertises ExtendedDesktopSize and reads its rectangles (payload kept raw for
/// [`ExtendedDesktopSize::from_rectangle`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtendedDesktopSizeEncoding;

impl PseudoEncoding for ExtendedDesktopSizeEncoding {
    fn wire_value(&self) -> i32 {
        EXTENDED_DESKTOP_SIZE_ENCODING
    }

    fn name(&self) -> &'static str {
        "ExtendedDesktopSize"
    }
}

impl RfbDecoder for ExtendedDesktopSizeEncoding {
    fn encoding(&self) -> i32 {
        EXTENDED_DESKTOP_SIZE_ENCODING
    }

    fn decode<'a>(
        &'a mut self,
        header: RectangleHeader,
        _pixel_format: &'a PixelFormat,
        reader: &'a mut (dyn AsyncRead + Unpin + Send),
    ) -> BoxFuture<'a, Result<DecodedRectangle, RfbError>> {
        Box::pin(async move {
            let mut head = [0u8; 4];
            reader.read_exact(&mut head).await?;
            // At most 255 * 16 bytes: the count is one byte.
            let mut data = vec![0u8; 4 + usize::from(head[0]) * SCREEN_LEN];
            data[..4].copy_from_slice(&head);
            reader.read_exact(&mut data[4..]).await?;
            Ok(DecodedRectangle { header, data })
        })
    }
}

/// A SetDesktopSize request, checked against [`MAX_DESKTOP_SIDE`] when built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDesktopSize {
    layout: ScreenLayout,
}

impl SetDesktopSize {
    /// Refuses a layout this client could not display (see the module docs).
    pub fn new(layout: ScreenLayout) -> Result<Self, LayoutError> {
        if layout.width > MAX_DESKTOP_SIDE || layout.height > MAX_DESKTOP_SIDE {
            return Err(LayoutError::TooLarge {
                width: u32::from(layout.width),
                height: u32::from(layout.height),
            });
        }
        Ok(Self { layout })
    }

    /// Builds the smallest desktop holding `screens` (from the origin) and checks it, so a
    /// total above `u16` is refused rather than wrapped.
    pub fn enclosing(screens: Vec<Screen>) -> Result<Self, LayoutError> {
        let width = screens.iter().map(Screen::right).max().unwrap_or(0);
        let height = screens.iter().map(Screen::bottom).max().unwrap_or(0);
        if width > u32::from(MAX_DESKTOP_SIDE) || height > u32::from(MAX_DESKTOP_SIDE) {
            return Err(LayoutError::TooLarge { width, height });
        }
        let (width, height) = (width as u16, height as u16);
        Self::new(ScreenLayout::new(width, height, screens)?)
    }

    pub fn layout(&self) -> &ScreenLayout {
        &self.layout
    }

    /// The wire bytes: type, padding, width, height, count, padding, screens.
    pub fn to_bytes(&self) -> Vec<u8> {
        let screens = self.layout.screens();
        let mut out = Vec::with_capacity(8 + screens.len() * SCREEN_LEN);
        out.extend_from_slice(&[SET_DESKTOP_SIZE_MESSAGE, 0]);
        out.extend_from_slice(&self.layout.width.to_be_bytes());
        out.extend_from_slice(&self.layout.height.to_be_bytes());
        // `ScreenLayout::new` keeps the count within a byte.
        out.extend_from_slice(&[screens.len() as u8, 0]);
        for screen in screens {
            screen.write(&mut out);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::{DecoderRegistry, read_framebuffer_update};
    use crate::pseudo::PseudoRectangle;

    fn screen(id: u32, x: u16, y: u16, width: u16, height: u16) -> Screen {
        Screen {
            id,
            x,
            y,
            width,
            height,
            flags: 0,
        }
    }

    fn header(x: u16, y: u16, width: u16, height: u16) -> RectangleHeader {
        RectangleHeader {
            x,
            y,
            width,
            height,
            encoding: EXTENDED_DESKTOP_SIZE_ENCODING,
        }
    }

    fn payload(screens: &[Screen]) -> Vec<u8> {
        let mut out = vec![screens.len() as u8, 0, 0, 0];
        for screen in screens {
            screen.write(&mut out);
        }
        out
    }

    /// A 1920x1080 head next to a 1280x1024 head offset 56 pixels down (not top-aligned).
    fn offset_pair() -> [Screen; 2] {
        [
            Screen {
                flags: 0x8000_0001,
                ..screen(7, 0, 0, 1920, 1080)
            },
            screen(9, 1920, 56, 1280, 1024),
        ]
    }

    #[tokio::test]
    async fn a_two_head_offset_layout_is_read_from_the_wire_without_eating_the_next_bytes() {
        let screens = offset_pair();
        // Update body: padding, 1 rectangle, header (reason 0, status 0, 3200x1080), payload.
        let mut wire = vec![0u8, 0, 1];
        for value in [0u16, 0, 3200, 1080] {
            wire.extend_from_slice(&value.to_be_bytes());
        }
        wire.extend_from_slice(&EXTENDED_DESKTOP_SIZE_ENCODING.to_be_bytes());
        wire.extend_from_slice(&payload(&screens));
        wire.push(0xAA);
        let mut reader: &[u8] = &wire;
        let mut registry = DecoderRegistry::with_extended();
        let rectangles =
            read_framebuffer_update(&mut reader, &PixelFormat::rgb_888(), &mut registry)
                .await
                .unwrap();
        assert_eq!(reader, [0xAA]);

        let Some(PseudoRectangle::ExtendedDesktopSize(layout)) =
            PseudoRectangle::from_rectangle(&rectangles[0]).unwrap()
        else {
            panic!("an ExtendedDesktopSize rectangle");
        };
        assert_eq!(layout.reason, LayoutReason::Server);
        assert_eq!(layout.status, LayoutStatus::Ok);
        assert!(!layout.is_refusal());
        assert_eq!(
            (layout.layout.width(), layout.layout.height()),
            (3200, 1080)
        );
        assert_eq!(
            layout.layout.screens(),
            &screens,
            "ids, offsets and flags kept"
        );
        assert!(layout.layout.is_multi_head());
    }

    #[test]
    fn reasons_and_status_codes_follow_the_spec() {
        let body = payload(&[screen(1, 0, 0, 8, 8)]);
        let parsed = |x, y| ExtendedDesktopSize::parse(header(x, y, 8, 8), &body).unwrap();
        assert_eq!(parsed(1, 0).reason, LayoutReason::ThisClient);
        assert!(!parsed(1, 0).is_refusal());
        assert_eq!(parsed(1, 1).status, LayoutStatus::Prohibited);
        assert_eq!(parsed(1, 3).status, LayoutStatus::InvalidLayout);
        assert_eq!(parsed(1, 77).status, LayoutStatus::Unknown(77));
        assert!(parsed(1, 2).is_refusal() && parsed(1, 77).is_refusal());
        assert!(
            !parsed(1, 4).is_refusal(),
            "forwarded is pending, not refused"
        );
        // Another client's change, and unknown reasons as a server change; y is ignored there.
        assert_eq!(parsed(2, 5).reason, LayoutReason::OtherClient);
        assert_eq!(parsed(2, 5).status, LayoutStatus::Ok);
        assert_eq!(parsed(9, 1).reason, LayoutReason::Server);
        assert!(!parsed(9, 1).is_refusal());
    }

    #[test]
    fn hostile_layouts_are_bounded_clipped_or_rejected_never_trusted() {
        // Truncated, padded or over-long payloads are errors.
        assert!(ExtendedDesktopSize::parse(header(0, 0, 8, 8), &[]).is_err());
        assert!(ExtendedDesktopSize::parse(header(0, 0, 8, 8), &[1, 0]).is_err());
        let mut short = payload(&[screen(1, 0, 0, 8, 8)]);
        short.pop();
        assert!(ExtendedDesktopSize::parse(header(0, 0, 8, 8), &short).is_err());
        let mut long = payload(&[screen(1, 0, 0, 8, 8)]);
        long.push(0);
        assert!(ExtendedDesktopSize::parse(header(0, 0, 8, 8), &long).is_err());
        // A count claiming 255 screens with no data behind it.
        assert!(ExtendedDesktopSize::parse(header(0, 0, 8, 8), &[255, 0, 0, 0]).is_err());

        // The most a server can send: 255 screens, all read, none outside the framebuffer.
        let many: Vec<Screen> = (0..255).map(|i| screen(i, 60_000, 0, 9_000, 9)).collect();
        let parsed = ExtendedDesktopSize::parse(header(0, 0, 100, 50), &payload(&many)).unwrap();
        assert!(parsed.layout.screens().is_empty(), "outside: dropped");

        // Screens hanging over the edge are cut to it; empty ones go.
        let layout = ExtendedDesktopSize::parse(
            header(0, 0, 100, 50),
            &payload(&[
                screen(1, 60, 10, 65_535, 65_535),
                screen(2, 0, 0, 0, 10),
                screen(3, 100, 0, 5, 5),
            ]),
        )
        .unwrap()
        .layout;
        assert_eq!(layout.screens(), &[screen(1, 60, 10, 40, 40)]);
    }

    #[test]
    fn set_desktop_size_is_built_byte_for_byte() {
        let [left, right] = offset_pair();
        let request = SetDesktopSize::enclosing(vec![left, right]).unwrap();
        assert_eq!(
            (request.layout().width(), request.layout().height()),
            (3200, 1080)
        );
        let bytes = request.to_bytes();
        let mut expected = vec![251, 0, 0x0C, 0x80, 0x04, 0x38, 2, 0];
        expected.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 0, 0x07, 0x80, 0x04, 0x38]);
        expected.extend_from_slice(&[0x80, 0, 0, 1]);
        expected.extend_from_slice(&[0, 0, 0, 9, 0x07, 0x80, 0, 56, 0x05, 0, 0x04, 0]);
        expected.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(bytes, expected);
        // What the server echoes back (count, 3 padding bytes, the same screens) parses to the
        // same layout.
        let mut echo = vec![2, 0, 0, 0];
        echo.extend_from_slice(&bytes[8..]);
        let echoed = ExtendedDesktopSize::parse(header(1, 0, 3200, 1080), &echo).unwrap();
        assert_eq!(&echoed.layout, request.layout());
    }

    #[test]
    fn requests_above_the_ceiling_on_either_axis_are_refused_before_sending() {
        let wide = ScreenLayout::new(MAX_DESKTOP_SIDE + 1, 1080, vec![screen(0, 0, 0, 10, 10)]);
        assert_eq!(
            SetDesktopSize::new(wide.unwrap()),
            Err(LayoutError::TooLarge {
                width: 8193,
                height: 1080
            })
        );
        let tall = ScreenLayout::new(1920, MAX_DESKTOP_SIDE + 1, vec![screen(0, 0, 0, 10, 10)]);
        assert!(matches!(
            SetDesktopSize::new(tall.unwrap()),
            Err(LayoutError::TooLarge { .. })
        ));
        // Three 3840-wide heads side by side: 11520, beyond u16-safe maths too.
        let heads = (0..3).map(|i| screen(i, (i * 3840) as u16, 0, 3840, 2160));
        let error = SetDesktopSize::enclosing(heads.collect()).unwrap_err();
        assert_eq!(
            error,
            LayoutError::TooLarge {
                width: 11_520,
                height: 2160
            }
        );
        assert!(error.to_string().contains("8192"));
        // Exactly at the ceiling is fine.
        let edge = SetDesktopSize::enclosing(vec![screen(0, 0, 0, 8192, 8192)]).unwrap();
        assert_eq!(edge.layout().width(), 8192);
    }

    #[test]
    fn client_layouts_are_validated() {
        assert_eq!(ScreenLayout::new(0, 5, vec![]), Err(LayoutError::Empty));
        assert_eq!(
            ScreenLayout::new(5, 5, vec![]),
            Err(LayoutError::ScreenCount(0))
        );
        let too_many = (0..256).map(|i| screen(i, 0, 0, 1, 1)).collect();
        assert_eq!(
            ScreenLayout::new(5, 5, too_many),
            Err(LayoutError::ScreenCount(256))
        );
        assert_eq!(
            ScreenLayout::new(10, 10, vec![screen(4, 5, 0, 6, 10)]),
            Err(LayoutError::ScreenOutside(4))
        );
        assert_eq!(
            ScreenLayout::new(10, 10, vec![screen(4, 0, 0, 5, 5), screen(4, 5, 5, 5, 5)]),
            Err(LayoutError::DuplicateId(4))
        );
    }

    #[test]
    #[ignore = "writes fuzz/corpus/rfb_desktop_layout seed files"]
    fn write_fuzz_seeds() {
        use crate::decoders::fuzz_input::write_seed;
        // Input of the `rfb_desktop_layout` target: x, y, width, height (big-endian u16), then
        // the payload.
        let seed = |x: u16, y: u16, width: u16, height: u16, screens: &[Screen]| {
            let mut input = Vec::new();
            for value in [x, y, width, height] {
                input.extend_from_slice(&value.to_be_bytes());
            }
            input.extend_from_slice(&payload(screens));
            input
        };
        let [left, right] = offset_pair();
        write_seed(
            "rfb_desktop_layout",
            "two_offset_heads",
            &seed(0, 0, 3200, 1080, &[left, right]),
        );
        write_seed(
            "rfb_desktop_layout",
            "accepted_request",
            &seed(1, 0, 1920, 1080, &[screen(1, 0, 0, 1920, 1080)]),
        );
        write_seed(
            "rfb_desktop_layout",
            "refused_request",
            &seed(1, 3, 0, 0, &[screen(1, 0, 0, 0, 0)]),
        );
        write_seed(
            "rfb_desktop_layout",
            "overhanging_screen",
            &seed(0, 0, 100, 50, &[screen(5, 60, 10, u16::MAX, u16::MAX)]),
        );
    }

    #[test]
    fn an_inferred_split_covers_the_desktop_in_columns() {
        let layout = ScreenLayout::inferred_columns(3841, 1080, 2);
        assert_eq!(
            layout.screens(),
            &[screen(0, 0, 0, 1920, 1080), screen(1, 1920, 0, 1921, 1080)]
        );
        assert_eq!(ScreenLayout::inferred_columns(3, 2, 10).screens().len(), 3);
        assert_eq!(ScreenLayout::inferred_column_count(3840, 1080), 2);
        assert_eq!(ScreenLayout::inferred_column_count(5760, 1080), 3);
        assert_eq!(ScreenLayout::inferred_column_count(1024, 768), 2);
        assert_eq!(ScreenLayout::inferred_column_count(60_000, 1), 8);
        assert_eq!(ScreenLayout::single(0, 5).screens().len(), 0);
    }
}
