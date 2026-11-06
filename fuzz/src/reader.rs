//! Forgiving cursor over the fuzz input bytes.

/// Reads bytes and small integers from an input slice. Reading past the end yields zeros
/// rather than failing, so every input decodes to something and truncating a seed keeps it
/// valid.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_exhausted(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn u8(&mut self) -> u8 {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1).min(self.data.len());
        byte
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes([self.u8(), self.u8()])
    }

    /// Up to `max` bytes (length taken from the next byte), possibly fewer at the end.
    pub fn bytes(&mut self, max: usize) -> &'a [u8] {
        let len = usize::from(self.u8()).min(max);
        let start = self.pos.min(self.data.len());
        let end = (start + len).min(self.data.len());
        self.pos = end;
        &self.data[start..end]
    }

    /// Everything not yet read.
    pub fn rest(&mut self) -> &'a [u8] {
        let start = self.pos.min(self.data.len());
        self.pos = self.data.len();
        &self.data[start..]
    }

    pub fn dimension(&mut self) -> usize {
        dimension_from_byte(self.u8())
    }

    /// A repeat count for an edit operation: mostly small, with the overflow-prone extremes
    /// (`u16::MAX`, `u32::MAX`, `usize::MAX`) reachable from a single byte.
    pub fn count(&mut self) -> usize {
        match self.u8() {
            b @ 0..=239 => usize::from(b),
            b @ 240..=249 => (usize::from(b) - 239) * 1000,
            250 => usize::from(u16::MAX),
            251 => u32::MAX as usize,
            252 => usize::MAX / 2,
            _ => usize::MAX,
        }
    }
}

/// A terminal dimension: mostly small (0..=239, including the zero and one column edge
/// cases the grid must clamp), sometimes up to the 4096 limit and slightly past it.
pub fn dimension_from_byte(raw: u8) -> usize {
    let raw = usize::from(raw);
    if raw >= 240 { (raw - 239) * 300 } else { raw }
}

/// Most cells a fuzz-selected window may have. The grid accepts up to 4096 x 4096, but
/// filling and re-wrapping all 16.7 million cells of one takes seconds (about 8 s for a
/// resize in a release build) and even 262144 cells cost about 25 ms per resize, which
/// would starve the fuzzer; long or wide windows stay reachable, just not both at once. The
/// limit was 65536 cells until it was lowered (`grid_ops` ran 5 exec/s); a window of 16384 cells
/// still allows 4096 x 4 and 4 x 4096 and the 128 x 128 square.
pub const MAX_CELLS: usize = 1 << 14;

/// Requested `rows` x `cols` reduced (columns first) so the area fits [`MAX_CELLS`].
pub fn bounded_size(rows: usize, cols: usize) -> (usize, usize) {
    let (r, c) = (rows.clamp(1, 4096), cols.clamp(1, 4096));
    if r * c <= MAX_CELLS {
        (rows, cols)
    } else {
        (rows, MAX_CELLS / r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_size_keeps_small_and_thin_windows() {
        assert_eq!(bounded_size(24, 80), (24, 80));
        assert_eq!(bounded_size(0, 0), (0, 0));
        assert_eq!(bounded_size(4096, 4), (4096, 4));
        assert_eq!(bounded_size(4096, 16), (4096, 4));
        assert_eq!(bounded_size(2, 4800), (2, 4800));
        assert_eq!(bounded_size(4800, 4800), (4800, 4));
    }

    #[test]
    fn reads_zeros_past_the_end() {
        let mut r = Reader::new(&[7]);
        assert_eq!(r.u8(), 7);
        assert!(r.is_exhausted());
        assert_eq!(r.u16(), 0);
        assert!(r.bytes(10).is_empty());
        assert!(r.rest().is_empty());
    }

    #[test]
    fn bytes_respects_length_prefix_and_cap() {
        let mut r = Reader::new(&[3, 1, 2, 3, 200, 9, 9]);
        assert_eq!(r.bytes(10), [1, 2, 3]);
        assert_eq!(r.bytes(1), [9]);
        assert_eq!(r.rest(), [9]);
    }

    #[test]
    fn dimension_covers_zero_small_and_large() {
        assert_eq!(Reader::new(&[0]).dimension(), 0);
        assert_eq!(Reader::new(&[80]).dimension(), 80);
        assert_eq!(Reader::new(&[255]).dimension(), 4800);
    }
}
