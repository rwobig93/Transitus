//! RFC 6143 section 7.4 `PIXEL_FORMAT` structure.

/// Wire-format pixel format (16 bytes, RFC 6143 section 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// The fixed wire length of a `PIXEL_FORMAT` structure.
    pub const WIRE_LEN: usize = 16;

    /// A common true-colour default: 32 bits per pixel, depth 24,
    /// little-endian, 8 bits per channel.
    pub const fn rgb_888() -> Self {
        Self {
            bits_per_pixel: 32,
            depth: 24,
            big_endian: false,
            true_colour: true,
            red_max: 255,
            green_max: 255,
            blue_max: 255,
            red_shift: 16,
            green_shift: 8,
            blue_shift: 0,
        }
    }

    /// Serialises to the 16-byte wire format.
    pub fn to_bytes(self) -> [u8; Self::WIRE_LEN] {
        let mut bytes = [0u8; Self::WIRE_LEN];
        bytes[0] = self.bits_per_pixel;
        bytes[1] = self.depth;
        bytes[2] = u8::from(self.big_endian);
        bytes[3] = u8::from(self.true_colour);
        bytes[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        bytes[10] = self.red_shift;
        bytes[11] = self.green_shift;
        bytes[12] = self.blue_shift;
        // bytes[13..16] are 3 padding bytes, left zeroed.
        bytes
    }

    /// Parses the 16-byte wire format. Infallible: every bit pattern in a
    /// well-sized buffer decodes to *some* `PixelFormat` (the server is free
    /// to pick unusual but structurally valid values); callers that need to
    /// reject a pixel format they cannot render do so themselves.
    pub fn from_bytes(bytes: &[u8; Self::WIRE_LEN]) -> Self {
        Self {
            bits_per_pixel: bytes[0],
            depth: bytes[1],
            big_endian: bytes[2] != 0,
            true_colour: bytes[3] != 0,
            red_max: u16::from_be_bytes([bytes[4], bytes[5]]),
            green_max: u16::from_be_bytes([bytes[6], bytes[7]]),
            blue_max: u16::from_be_bytes([bytes[8], bytes[9]]),
            red_shift: bytes[10],
            green_shift: bytes[11],
            blue_shift: bytes[12],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_bytes() {
        let format = PixelFormat::rgb_888();
        assert_eq!(PixelFormat::from_bytes(&format.to_bytes()), format);
    }

    #[test]
    fn from_bytes_never_panics_on_arbitrary_input() {
        for byte in [0u8, 0x7F, 0xFF] {
            let bytes = [byte; PixelFormat::WIRE_LEN];
            let format = PixelFormat::from_bytes(&bytes);
            assert_eq!(format.bits_per_pixel, byte);
        }
    }
}
