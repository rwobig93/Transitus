//! Reads a file for the viewer: how much of it to load, and which view suits it.
//!
//! Everything here runs off the UI thread and has no iced types, so the detection and the size
//! caps test directly. [`Loader::load`] never reads more than the caps allow: the text cap, the
//! image cap, and for the hex view only the head of the file.

use std::fs::File;
use std::io::{self, Cursor, Read};
use std::path::Path;

use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};

const KIB: usize = 1024;
const MIB: u64 = 1024 * 1024;

/// Bytes looked at to tell text from binary.
const SNIFF_BYTES: usize = 64 * KIB;

/// At most this share of the sniffed bytes (one in `CONTROL_SHARE`) may be control bytes in
/// something shown as text.
const CONTROL_SHARE: usize = 100;

/// How much of a file each view loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// Largest file shown as text.
    pub text: u64,
    /// Largest file decoded as an image.
    pub image: u64,
    /// Largest decoded RGBA image kept in memory.
    pub decoded: u64,
    /// Bytes of the file head the hex view shows.
    pub hex: usize,
    /// Largest image width or height decoded.
    pub dimension: u32,
    /// Longest line, in characters, of a file shown as text. A longer one is shown as hex: laying
    /// out a single huge line would hold up the window.
    pub line: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            text: 10 * MIB,
            image: 50 * MIB,
            decoded: 256 * MIB,
            hex: usize::try_from(MIB).unwrap_or(usize::MAX),
            dimension: 16_384,
            line: 64 * KIB,
        }
    }
}

impl Caps {
    /// How many bytes of a file are worth fetching to view it: one more than the largest view
    /// takes, so a longer file still shows as too large for its view.
    pub fn download_limit(&self) -> u64 {
        self.text.max(self.image).max(self.hex as u64) + 1
    }
}

/// A way of looking at a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Text,
    Image,
    Hex,
}

/// The image formats the viewer decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Webp,
}

impl ImageKind {
    /// The format whose signature `head` starts with.
    pub fn sniff(head: &[u8]) -> Option<Self> {
        if head.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Self::Png)
        } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpeg)
        } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
            Some(Self::Gif)
        } else if head.len() >= 12 && head.starts_with(b"RIFF") && &head[8..12] == b"WEBP" {
            Some(Self::Webp)
        } else if Self::is_bmp(head) {
            Some(Self::Bmp)
        } else {
            None
        }
    }

    /// "BM" alone is too common a start for text: the bitmap header size that follows the file
    /// header must be one of the known ones.
    fn is_bmp(head: &[u8]) -> bool {
        let Some(size) = head.get(14..18) else {
            return false;
        };
        let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]);
        head.starts_with(b"BM") && matches!(size, 12 | 40 | 52 | 56 | 64 | 108 | 124)
    }

    fn format(self) -> ImageFormat {
        match self {
            Self::Png => ImageFormat::Png,
            Self::Jpeg => ImageFormat::Jpeg,
            Self::Gif => ImageFormat::Gif,
            Self::Bmp => ImageFormat::Bmp,
            Self::Webp => ImageFormat::WebP,
        }
    }
}

/// How the bytes of a text file are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

impl TextEncoding {
    /// The text `bytes` hold; `None` when they are not valid in this encoding.
    pub fn decode(self, bytes: &[u8]) -> Option<String> {
        match self {
            Self::Utf8 => String::from_utf8(bytes.to_vec()).ok(),
            Self::Utf8Bom => String::from_utf8(bytes.get(3..)?.to_vec()).ok(),
            Self::Utf16Le => Self::utf16(bytes.get(2..)?, u16::from_le_bytes),
            Self::Utf16Be => Self::utf16(bytes.get(2..)?, u16::from_be_bytes),
        }
    }

    fn utf16(bytes: &[u8], unit: fn([u8; 2]) -> u16) -> Option<String> {
        let (pairs, rest) = bytes.as_chunks::<2>();
        if !rest.is_empty() {
            return None;
        }
        char::decode_utf16(pairs.iter().copied().map(unit))
            .collect::<Result<String, _>>()
            .ok()
    }
}

/// What the start of a file says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sniffed {
    Image(ImageKind),
    Text(TextEncoding),
    Binary,
}

impl Sniffed {
    /// Classifies a file by its first bytes: an image signature, a byte order mark, or UTF-8
    /// with few control bytes and no NUL. Anything else is binary.
    pub fn of(head: &[u8]) -> Self {
        if let Some(kind) = ImageKind::sniff(head) {
            return Self::Image(kind);
        }
        if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Self::Text(TextEncoding::Utf8Bom);
        }
        if head.starts_with(&[0xFF, 0xFE]) {
            return Self::Text(TextEncoding::Utf16Le);
        }
        if head.starts_with(&[0xFE, 0xFF]) {
            return Self::Text(TextEncoding::Utf16Be);
        }
        if Self::is_utf8_text(head) {
            Self::Text(TextEncoding::Utf8)
        } else {
            Self::Binary
        }
    }

    fn is_utf8_text(head: &[u8]) -> bool {
        // A multi-byte character cut by the end of the sample is not an error.
        let cut_at_end = match std::str::from_utf8(head) {
            Ok(_) => true,
            Err(error) => error.error_len().is_none(),
        };
        if !cut_at_end || head.contains(&0) {
            return false;
        }
        let controls = head
            .iter()
            .filter(|&&byte| (byte < 0x20 && !b"\t\n\r\x0c\x1b".contains(&byte)) || byte == 0x7f)
            .count();
        controls * CONTROL_SHARE <= head.len()
    }
}

/// A decoded image.
#[derive(Clone, Debug)]
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Why a file is not shown in the view that suits it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A text file over the text cap.
    TextTooLarge { limit: u64 },
    /// An image over the image cap.
    ImageTooLarge { limit: u64 },
    /// A text file with a line longer than the line cap.
    LineTooLong { limit: usize },
    /// An image the decoder refused (too many pixels, or damaged); the reason is its message.
    ImageRejected(String),
}

/// A loaded file: the views it supports and what they show.
#[derive(Clone, Debug)]
pub struct Document {
    /// Size of the file on disk.
    pub size: u64,
    /// The view to open first.
    pub mode: Mode,
    pub text: Option<String>,
    /// Characters in the longest line of `text`.
    pub widest: usize,
    pub image: Option<Picture>,
    /// The first bytes of the file, for the hex view.
    pub head: Vec<u8>,
    pub notice: Option<Notice>,
}

impl Document {
    /// The views this file has, in toolbar order.
    pub fn modes(&self) -> Vec<Mode> {
        let mut modes = Vec::with_capacity(3);
        if self.text.is_some() {
            modes.push(Mode::Text);
        }
        if self.image.is_some() {
            modes.push(Mode::Image);
        }
        modes.push(Mode::Hex);
        modes
    }

    /// Whether the hex view shows less than the whole file.
    pub fn hex_truncated(&self) -> bool {
        (self.head.len() as u64) < self.size
    }

    /// A file shown as hex only; the loader fills in the head.
    fn hex(size: u64, notice: Option<Notice>) -> Self {
        Self {
            size,
            mode: Mode::Hex,
            text: None,
            widest: 0,
            image: None,
            head: Vec::new(),
            notice,
        }
    }
}

/// Loads files within [`Caps`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Loader {
    caps: Caps,
}

impl Loader {
    #[cfg(test)]
    pub fn new(caps: Caps) -> Self {
        Self { caps }
    }

    /// Reads `path`. A file too large for the view that suits it, or an image that cannot be
    /// decoded, falls back to the hex view with a [`Notice`].
    pub fn load(&self, path: &Path) -> io::Result<Document> {
        let mut file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        let size = meta.len();
        let mut head = Vec::new();
        let head_len = self.caps.hex.max(SNIFF_BYTES) as u64;
        (&mut file).take(head_len).read_to_end(&mut head)?;
        let sniffed = Sniffed::of(&head[..head.len().min(SNIFF_BYTES)]);

        let mut document = match sniffed {
            Sniffed::Image(_) if size > self.caps.image => Document::hex(
                size,
                Some(Notice::ImageTooLarge {
                    limit: self.caps.image,
                }),
            ),
            Sniffed::Text(_) if size > self.caps.text => Document::hex(
                size,
                Some(Notice::TextTooLarge {
                    limit: self.caps.text,
                }),
            ),
            Sniffed::Image(kind) => {
                let all = Self::all(file, &head, self.caps.image)?;
                self.image_document(size, kind, &all)
            }
            Sniffed::Text(encoding) => {
                let all = Self::all(file, &head, self.caps.text)?;
                self.text_document(size, encoding, &all)
            }
            Sniffed::Binary => Document::hex(size, None),
        };
        head.truncate(self.caps.hex);
        document.head = head;
        Ok(document)
    }

    /// `head` followed by the rest of `file` (already read as far as `head`), `limit` bytes at
    /// most in all.
    fn all(file: File, head: &[u8], limit: u64) -> io::Result<Vec<u8>> {
        let mut all = head.to_vec();
        file.take(limit.saturating_sub(head.len() as u64))
            .read_to_end(&mut all)?;
        Ok(all)
    }

    fn text_document(&self, size: u64, encoding: TextEncoding, bytes: &[u8]) -> Document {
        let Some(text) = encoding.decode(bytes) else {
            return Document::hex(size, None);
        };
        let widest = text
            .lines()
            .map(|line| line.chars().count())
            .max()
            .unwrap_or(0);
        if widest > self.caps.line {
            return Document::hex(
                size,
                Some(Notice::LineTooLong {
                    limit: self.caps.line,
                }),
            );
        }
        Document {
            mode: Mode::Text,
            text: Some(text),
            widest,
            ..Document::hex(size, None)
        }
    }

    fn image_document(&self, size: u64, kind: ImageKind, bytes: &[u8]) -> Document {
        match self.decode(kind, bytes) {
            Ok(picture) => Document {
                mode: Mode::Image,
                image: Some(picture),
                ..Document::hex(size, None)
            },
            Err(reason) => Document::hex(size, Some(Notice::ImageRejected(reason))),
        }
    }

    fn decode(&self, kind: ImageKind, bytes: &[u8]) -> Result<Picture, String> {
        let mut limits = Limits::default();
        limits.max_image_width = Some(self.caps.dimension);
        limits.max_image_height = Some(self.caps.dimension);
        limits.max_alloc = Some(self.caps.decoded);
        let mut reader = ImageReader::with_format(Cursor::new(bytes), kind.format());
        reader.limits(limits);
        let decoder = reader.into_decoder().map_err(|error| error.to_string())?;
        let (width, height) = decoder.dimensions();
        let rgba_bytes = u64::from(width) * u64::from(height) * 4;
        if rgba_bytes > self.caps.decoded {
            return Err(format!(
                "the decoded image would use more than {} bytes",
                self.caps.decoded
            ));
        }
        let rgba = DynamicImage::from_decoder(decoder)
            .map_err(|error| error.to_string())?
            .into_rgba8();
        Ok(Picture {
            width: rgba.width(),
            height: rgba.height(),
            rgba: rgba.into_raw(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use image::{ImageEncoder, codecs::png::PngEncoder};

    use super::*;

    fn png(width: u32, height: u32) -> Vec<u8> {
        let pixels = vec![200u8; (width * height * 4) as usize];
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(&pixels, width, height, image::ExtendedColorType::Rgba8)
            .expect("encode");
        out
    }

    fn gray_png(width: u32, height: u32) -> Vec<u8> {
        let pixels = vec![200u8; (width * height) as usize];
        let mut out = Vec::new();
        PngEncoder::new(&mut out)
            .write_image(&pixels, width, height, image::ExtendedColorType::L8)
            .expect("encode");
        out
    }

    fn file(bytes: &[u8]) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("temp file");
        file.write_all(bytes).expect("write");
        file
    }

    fn load(bytes: &[u8], caps: Caps) -> Document {
        Loader::new(caps)
            .load(file(bytes).path())
            .expect("a document")
    }

    fn utf16(text: &str, little: bool) -> Vec<u8> {
        let mut out = if little {
            vec![0xFF, 0xFE]
        } else {
            vec![0xFE, 0xFF]
        };
        for unit in text.encode_utf16() {
            out.extend(if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        out
    }

    #[test]
    fn every_image_signature_is_recognised() {
        let bmp = {
            let mut bytes = b"BM".to_vec();
            bytes.resize(14, 0);
            bytes.extend(40u32.to_le_bytes());
            bytes
        };
        let cases: [(&[u8], ImageKind); 6] = [
            (b"\x89PNG\r\n\x1a\n\0\0", ImageKind::Png),
            (&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0], ImageKind::Jpeg),
            (b"GIF87a\x01\0", ImageKind::Gif),
            (b"GIF89a\x01\0", ImageKind::Gif),
            (b"RIFF\x10\0\0\0WEBPVP8 ", ImageKind::Webp),
            (&bmp, ImageKind::Bmp),
        ];
        for (head, kind) in cases {
            assert_eq!(Sniffed::of(head), Sniffed::Image(kind), "{kind:?}");
        }
    }

    #[test]
    fn text_that_starts_like_an_image_is_still_text() {
        assert_eq!(
            Sniffed::of(b"BM is a prefix of this sentence."),
            Sniffed::Text(TextEncoding::Utf8)
        );
        assert_eq!(
            Sniffed::of(b"RIFF is not WEBP, as this is plain text"),
            Sniffed::Text(TextEncoding::Utf8)
        );
    }

    #[test]
    fn utf8_with_and_without_a_mark_and_utf16_with_a_mark_are_text() {
        assert_eq!(Sniffed::of(b""), Sniffed::Text(TextEncoding::Utf8));
        assert_eq!(
            Sniffed::of("tab\there\r\nnaive caf\u{e9}\n".as_bytes()),
            Sniffed::Text(TextEncoding::Utf8)
        );
        assert_eq!(
            Sniffed::of(b"\xEF\xBB\xBFhello"),
            Sniffed::Text(TextEncoding::Utf8Bom)
        );
        assert_eq!(
            Sniffed::of(&utf16("hi", true)),
            Sniffed::Text(TextEncoding::Utf16Le)
        );
        assert_eq!(
            Sniffed::of(&utf16("hi", false)),
            Sniffed::Text(TextEncoding::Utf16Be)
        );
    }

    #[test]
    fn a_character_cut_by_the_sample_end_is_not_binary() {
        let text = "caf\u{e9}".as_bytes();
        assert_eq!(
            Sniffed::of(&text[..text.len() - 1]),
            Sniffed::Text(TextEncoding::Utf8)
        );
    }

    #[test]
    fn nul_bytes_invalid_utf8_and_many_control_bytes_are_binary() {
        assert_eq!(Sniffed::of(b"text\0text"), Sniffed::Binary);
        assert_eq!(Sniffed::of(&[0x80, 0x81, 0x82, 0x83]), Sniffed::Binary);
        let mut noisy = vec![b'a'; 200];
        noisy[..10].fill(0x01);
        assert_eq!(Sniffed::of(&noisy), Sniffed::Binary);
        let mut few = vec![b'a'; 200];
        few[0] = 0x01;
        assert_eq!(Sniffed::of(&few), Sniffed::Text(TextEncoding::Utf8));
    }

    #[test]
    fn utf16_decodes_and_an_odd_or_broken_stream_does_not() {
        let le = utf16("h\u{e9}llo \u{1f600}", true);
        assert_eq!(
            TextEncoding::Utf16Le.decode(&le).as_deref(),
            Some("h\u{e9}llo \u{1f600}")
        );
        let be = utf16("hi", false);
        assert_eq!(TextEncoding::Utf16Be.decode(&be).as_deref(), Some("hi"));
        assert_eq!(TextEncoding::Utf16Le.decode(&le[..le.len() - 1]), None);
        assert_eq!(
            TextEncoding::Utf16Le.decode(&[0xFF, 0xFE, 0x00, 0xD8]),
            None,
            "a lone surrogate"
        );
        assert_eq!(
            TextEncoding::Utf8Bom.decode(b"\xEF\xBB\xBFok").as_deref(),
            Some("ok")
        );
    }

    #[test]
    fn a_text_file_loads_as_text_and_keeps_its_head_for_the_hex_view() {
        let document = load("one\ntwo\n".as_bytes(), Caps::default());
        assert_eq!(document.mode, Mode::Text);
        assert_eq!(document.text.as_deref(), Some("one\ntwo\n"));
        assert_eq!(document.head, b"one\ntwo\n");
        assert_eq!(document.modes(), [Mode::Text, Mode::Hex]);
        assert!(!document.hex_truncated());
    }

    #[test]
    fn the_download_limit_is_one_byte_past_the_largest_view() {
        let caps = Caps::default();
        assert_eq!(caps.download_limit(), 50 * MIB + 1);
        let small = Caps {
            text: 10,
            image: 20,
            hex: 30,
            ..caps
        };
        assert_eq!(small.download_limit(), 31);
    }

    #[test]
    fn a_text_file_with_one_very_long_line_opens_as_hex_with_a_notice() {
        let caps = Caps::default();
        let long = vec![b'a'; 100 * KIB];
        let document = load(&long, caps);
        assert_eq!(document.mode, Mode::Hex);
        assert!(document.text.is_none());
        assert_eq!(
            document.notice,
            Some(Notice::LineTooLong { limit: caps.line })
        );
        assert_eq!(document.modes(), [Mode::Hex]);

        let mut at_the_cap = vec![b'a'; caps.line];
        at_the_cap.extend_from_slice(b"\nshort\n");
        let document = load(&at_the_cap, caps);
        assert_eq!(document.mode, Mode::Text);
        assert_eq!(document.widest, caps.line);
    }

    #[test]
    fn the_widest_line_is_measured_while_loading() {
        let document = load("ab\nabcdef\nabc\n".as_bytes(), Caps::default());
        assert_eq!(document.widest, 6);
        assert_eq!(load(b"", Caps::default()).widest, 0);
    }

    #[test]
    fn a_text_file_over_the_cap_opens_as_hex_with_a_notice() {
        let caps = Caps {
            text: 100,
            hex: 40,
            ..Caps::default()
        };
        let document = load(&[b'a'; 101], caps);
        assert_eq!(document.mode, Mode::Hex);
        assert!(document.text.is_none());
        assert_eq!(document.notice, Some(Notice::TextTooLarge { limit: 100 }));
        assert_eq!(document.head.len(), 40);
        assert!(document.hex_truncated());

        let within = load(&[b'a'; 100], caps);
        assert_eq!(within.mode, Mode::Text);
        assert_eq!(within.text.map(|text| text.len()), Some(100));
    }

    #[test]
    fn the_hex_view_gets_only_the_head_of_a_large_binary_file() {
        let caps = Caps {
            hex: 1000,
            ..Caps::default()
        };
        let document = load(&vec![0u8; 5000], caps);
        assert_eq!(document.mode, Mode::Hex);
        assert_eq!(document.head.len(), 1000);
        assert_eq!(document.size, 5000);
        assert!(document.hex_truncated());
        assert_eq!(document.notice, None);
    }

    #[test]
    fn a_png_loads_as_an_image_with_its_size_and_pixels() {
        let document = load(&png(3, 2), Caps::default());
        assert_eq!(document.mode, Mode::Image);
        let picture = document.image.as_ref().expect("a picture");
        assert_eq!((picture.width, picture.height), (3, 2));
        assert_eq!(picture.rgba.len(), 3 * 2 * 4);
        assert_eq!(picture.rgba[..4], [200, 200, 200, 200]);
        assert_eq!(document.modes(), [Mode::Image, Mode::Hex]);
    }

    #[test]
    fn an_image_over_the_cap_is_rejected_with_a_notice_and_shown_as_hex() {
        let bytes = png(4, 4);
        let caps = Caps {
            image: bytes.len() as u64 - 1,
            ..Caps::default()
        };
        let document = load(&bytes, caps);
        assert_eq!(document.mode, Mode::Hex);
        assert!(document.image.is_none());
        assert_eq!(
            document.notice,
            Some(Notice::ImageTooLarge {
                limit: bytes.len() as u64 - 1
            })
        );
        assert!(!document.head.is_empty());
    }

    #[test]
    fn an_image_wider_than_the_dimension_limit_is_rejected() {
        let caps = Caps {
            dimension: 8,
            ..Caps::default()
        };
        let document = load(&png(9, 2), caps);
        assert_eq!(document.mode, Mode::Hex);
        assert!(matches!(document.notice, Some(Notice::ImageRejected(_))));
        assert_eq!(load(&png(8, 8), caps).mode, Mode::Image);
    }

    #[test]
    fn an_image_whose_decoded_size_is_over_the_cap_is_rejected() {
        let caps = Caps {
            decoded: 64 * 1024,
            ..Caps::default()
        };
        let document = load(&gray_png(200, 200), caps);
        assert_eq!(document.mode, Mode::Hex);
        assert!(matches!(&document.notice, Some(Notice::ImageRejected(m)) if m.contains("65536")));
        assert_eq!(load(&png(100, 100), caps).mode, Mode::Image);
    }

    #[test]
    fn a_damaged_image_falls_back_to_hex_with_the_decoder_message() {
        let mut bytes = png(4, 4);
        bytes.truncate(bytes.len() / 2);
        let document = load(&bytes, Caps::default());
        assert_eq!(document.mode, Mode::Hex);
        assert!(matches!(&document.notice, Some(Notice::ImageRejected(m)) if !m.is_empty()));
    }

    #[test]
    fn utf16_files_load_as_text_and_a_folder_is_an_error() {
        let document = load(&utf16("a\nb", true), Caps::default());
        assert_eq!(document.text.as_deref(), Some("a\nb"));

        let dir = tempfile::tempdir().expect("dir");
        assert!(Loader::default().load(dir.path()).is_err());
        assert!(Loader::default().load(&dir.path().join("missing")).is_err());
    }
}
