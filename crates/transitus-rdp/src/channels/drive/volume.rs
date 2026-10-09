//! The size of the volume that holds the shared folder, as the server's volume queries report
//! it: probed from the open folder ([`VolumeProbe`]) and kept for a few seconds
//! ([`VolumeSpaceCache`]) because the server asks all the time.

use std::fmt;
use std::time::{Duration, Instant};

/// Sectors in one allocation unit the server is told about.
pub(super) const SECTORS_PER_UNIT: u32 = 8;
/// Bytes in one sector the server is told about.
pub(super) const BYTES_PER_SECTOR: u32 = 512;
/// Bytes in one allocation unit.
const UNIT_BYTES: u64 = SECTORS_PER_UNIT as u64 * BYTES_PER_SECTOR as u64;
/// How long a probe answer is reused.
const REPROBE_AFTER: Duration = Duration::from_secs(5);

/// Total and available space of a volume, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VolumeSpace {
    total_bytes: u64,
    free_bytes: u64,
}

/// [`VolumeSpace`] in the allocation units of the volume queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VolumeUnits {
    pub(super) total: i64,
    pub(super) free: i64,
}

impl VolumeSpace {
    /// What the server sees when the volume cannot be probed: 1 TiB with 512 GiB free.
    pub(super) const FALLBACK: Self = Self {
        total_bytes: 1 << 40,
        free_bytes: 1 << 39,
    };

    /// The space a probe found; `None` for a volume of no size, which no probe can mean.
    pub(crate) fn probed(total_bytes: u64, free_bytes: u64) -> Option<Self> {
        (total_bytes > 0).then_some(Self {
            total_bytes,
            free_bytes: free_bytes.min(total_bytes),
        })
    }

    /// The whole units of 4096 bytes, saturating at `i64::MAX`.
    pub(super) fn units(self) -> VolumeUnits {
        let units = |bytes: u64| i64::try_from(bytes / UNIT_BYTES).unwrap_or(i64::MAX);
        VolumeUnits {
            total: units(self.total_bytes),
            free: units(self.free_bytes),
        }
    }
}

/// Where the space of a volume comes from.
pub(super) trait VolumeProbe: fmt::Debug + Send {
    /// The current space, or `None` when it cannot be read.
    fn probe(&self) -> Option<VolumeSpace>;
}

/// A probe's answer, reused for [`REPROBE_AFTER`]; a failed probe is [`VolumeSpace::FALLBACK`].
#[derive(Debug)]
pub(super) struct VolumeSpaceCache {
    probe: Box<dyn VolumeProbe>,
    last: Option<(Instant, VolumeSpace)>,
}

impl VolumeSpaceCache {
    pub(super) fn new(probe: Box<dyn VolumeProbe>) -> Self {
        Self { probe, last: None }
    }

    /// The space at `now`, probing again when the last answer is old enough.
    pub(super) fn current(&mut self, now: Instant) -> VolumeSpace {
        if let Some((at, space)) = self.last
            && now.saturating_duration_since(at) < REPROBE_AFTER
        {
            return space;
        }
        let space = self.probe.probe().unwrap_or(VolumeSpace::FALLBACK);
        self.last = Some((now, space));
        space
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn units(total: u64, free: u64) -> (i64, i64) {
        let units = VolumeSpace::probed(total, free).expect("space").units();
        (units.total, units.free)
    }

    #[test]
    fn bytes_become_whole_units_of_4096() {
        assert_eq!(units(1, 0), (0, 0));
        assert_eq!(units(4096, 4095), (1, 0));
        assert_eq!(units(4096 * 10 + 4095, 4096 * 3 + 1), (10, 3));
        assert_eq!(
            units(1 << 40, 1 << 39),
            (256 * 1024 * 1024, 128 * 1024 * 1024)
        );
        assert_eq!(units(u64::MAX, u64::MAX), ((1 << 52) - 1, (1 << 52) - 1));
    }

    #[test]
    fn the_fallback_is_a_terabyte_volume_half_free() {
        let fallback = VolumeSpace::FALLBACK.units();
        assert_eq!(fallback.total, 256 * 1024 * 1024);
        assert_eq!(fallback.free, 128 * 1024 * 1024);
    }

    #[test]
    fn a_volume_of_no_size_is_no_probe_and_free_never_exceeds_total() {
        assert_eq!(VolumeSpace::probed(0, 0), None);
        assert_eq!(units(8192, 1 << 40), (2, 2));
    }

    #[derive(Debug)]
    struct Counting {
        calls: Arc<AtomicUsize>,
        answer: Option<VolumeSpace>,
    }

    impl VolumeProbe for Counting {
        fn probe(&self) -> Option<VolumeSpace> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.answer
        }
    }

    fn cache(answer: Option<VolumeSpace>) -> (VolumeSpaceCache, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let probe = Counting {
            calls: Arc::clone(&calls),
            answer,
        };
        (VolumeSpaceCache::new(Box::new(probe)), calls)
    }

    #[test]
    fn an_answer_is_reused_for_five_seconds() {
        let space = VolumeSpace::probed(1 << 30, 1 << 20).expect("space");
        let (mut cache, calls) = cache(Some(space));
        let start = Instant::now();
        assert_eq!(cache.current(start), space);
        assert_eq!(cache.current(start + Duration::from_millis(4999)), space);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.current(start + Duration::from_secs(5)), space);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        cache.current(start + Duration::from_secs(9));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failing_probe_reports_the_fallback_and_is_not_retried_at_once() {
        let (mut cache, calls) = cache(None);
        let start = Instant::now();
        assert_eq!(cache.current(start), VolumeSpace::FALLBACK);
        assert_eq!(
            cache.current(start + Duration::from_secs(1)),
            VolumeSpace::FALLBACK
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
