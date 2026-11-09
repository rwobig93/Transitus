//! The random extra delay of a trigger. The planner asks a [`Jitter`] so tests can give it a
//! seed and get the same delays every run.

use std::hash::{BuildHasher, Hasher, RandomState};

/// Picks the extra delay of one run.
pub trait Jitter {
    /// A number of seconds from 0 up to and including `max_secs`.
    fn up_to(&mut self, max_secs: u32) -> u32;
}

/// A SplitMix64 sequence; the same seed gives the same delays.
#[derive(Clone, Debug)]
pub struct SeededJitter {
    state: u64,
}

impl SeededJitter {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Seeded from the operating system's per-process random hash keys.
    pub fn from_entropy() -> Self {
        Self::new(RandomState::new().build_hasher().finish())
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Jitter for SeededJitter {
    fn up_to(&mut self, max_secs: u32) -> u32 {
        if max_secs == 0 {
            return 0;
        }
        // The modulo bias over 2^64 is far below a second's worth.
        (self.next() % (u64::from(max_secs) + 1)) as u32
    }
}

#[cfg(test)]
mod trigger_jitter {
    use super::*;

    #[test]
    fn a_draw_stays_within_its_bound_and_zero_means_no_delay() {
        let mut jitter = SeededJitter::new(7);
        assert_eq!(jitter.up_to(0), 0);
        let draws: Vec<u32> = (0..2000).map(|_| jitter.up_to(30)).collect();
        assert!(draws.iter().all(|&secs| secs <= 30));
        assert!(
            draws.contains(&0) && draws.contains(&30),
            "both ends are reached"
        );
        assert!(draws.iter().any(|&secs| secs != draws[0]), "it varies");
        let _ = jitter.up_to(u32::MAX);
    }

    #[test]
    fn the_same_seed_gives_the_same_delays() {
        let mut a = SeededJitter::new(42);
        let mut b = SeededJitter::new(42);
        let mut c = SeededJitter::new(43);
        let first: Vec<u32> = (0..20).map(|_| a.up_to(600)).collect();
        assert_eq!(first, (0..20).map(|_| b.up_to(600)).collect::<Vec<_>>());
        assert_ne!(first, (0..20).map(|_| c.up_to(600)).collect::<Vec<_>>());
    }
}
