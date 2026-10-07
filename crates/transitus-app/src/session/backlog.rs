//! Remote output received but not yet parsed (12-1).
//!
//! The parser stops early when a chunk asks for more work than one frame's budget (a REP or
//! DECALN flood, see `transitus_term::parser`), so a chunk can take several UI messages. The
//! backlog keeps the unparsed rest in arrival order; the registry feeds one parser call per
//! message and returns the pump's credit for a chunk only once all of it is parsed, so the
//! output window keeps bounding what is in flight.

use std::collections::VecDeque;

/// One pump chunk and how much of it the terminal has parsed.
#[derive(Debug)]
struct Pending {
    bytes: Vec<u8>,
    parsed: usize,
    /// Connection the chunk came from (credits go back to that pump only).
    generation: u64,
}

/// Unparsed output of one session tab, oldest chunk first.
#[derive(Debug, Default)]
pub struct OutputBacklog {
    chunks: VecDeque<Pending>,
}

impl OutputBacklog {
    pub fn push(&mut self, bytes: Vec<u8>, generation: u64) {
        self.chunks.push_back(Pending {
            bytes,
            parsed: 0,
            generation,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Bytes waiting to be parsed.
    pub fn len(&self) -> usize {
        self.chunks
            .iter()
            .map(|chunk| chunk.bytes.len() - chunk.parsed)
            .sum()
    }

    /// Passes the unparsed rest of the oldest chunk to `feed` once (`feed` returns how many
    /// bytes it consumed). Returns the chunk's generation when that finished it.
    pub fn step(&mut self, feed: impl FnOnce(&[u8]) -> usize) -> Option<u64> {
        let front = self.chunks.front_mut()?;
        let rest = &front.bytes[front.parsed..];
        if !rest.is_empty() {
            front.parsed += feed(rest).min(rest.len());
        }
        if front.parsed < front.bytes.len() {
            return None;
        }
        self.chunks.pop_front().map(|chunk| chunk.generation)
    }

    /// Drops everything (the tab has no terminal any more); returns each dropped chunk's
    /// generation.
    pub fn clear(&mut self) -> Vec<u64> {
        self.chunks
            .drain(..)
            .map(|chunk| chunk.generation)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_finish_in_order_after_partial_steps() {
        let mut backlog = OutputBacklog::default();
        backlog.push(b"abcdef".to_vec(), 1);
        backlog.push(Vec::new(), 1);
        backlog.push(b"gh".to_vec(), 2);
        assert_eq!(backlog.len(), 8);

        let mut seen = Vec::new();
        assert_eq!(backlog.step(|_| 4), None);
        assert_eq!(backlog.len(), 4);
        assert_eq!(
            backlog.step(|bytes| {
                seen.push(bytes.to_vec());
                bytes.len()
            }),
            Some(1)
        );
        assert_eq!(
            seen,
            [b"ef".to_vec()],
            "the rest of the first chunk, nothing more"
        );
        assert_eq!(
            backlog.step(|_| panic!("empty chunks are not fed")),
            Some(1)
        );
        assert_eq!(
            backlog.step(|bytes| bytes.len() + 10),
            Some(2),
            "over-report is clamped"
        );
        assert!(backlog.is_empty());
        assert_eq!(backlog.step(|_| 1), None);
    }

    #[test]
    fn clear_reports_every_dropped_chunk() {
        let mut backlog = OutputBacklog::default();
        backlog.push(b"a".to_vec(), 3);
        backlog.push(b"b".to_vec(), 4);
        assert_eq!(backlog.clear(), [3, 4]);
        assert!(backlog.is_empty());
    }
}
