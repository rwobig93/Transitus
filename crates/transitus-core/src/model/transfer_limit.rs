//! How many file transfers a file session runs at once.

use std::num::{NonZeroU8, NonZeroUsize};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::model::inherit::{Wire, wire_json_schema};

/// The transfers of an SFTP, SCP or FTP session that run at once, uploads and downloads
/// together; the rest wait in the queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferLimit {
    /// At most this many (1-64).
    Limited(NonZeroU8),
    /// Every queued transfer runs at once.
    Unlimited,
}

impl TransferLimit {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 64;
    pub const DEFAULT: Self = match NonZeroU8::new(5) {
        Some(count) => Self::Limited(count),
        None => Self::Unlimited,
    };

    /// A limit of `count` transfers; `None` outside 1-64.
    pub fn limited(count: u8) -> Option<Self> {
        NonZeroU8::new(count)
            .filter(|count| count.get() <= Self::MAX)
            .map(Self::Limited)
    }

    /// The most transfers that may run at once; `None` for no cap.
    pub fn cap(self) -> Option<NonZeroUsize> {
        match self {
            Self::Limited(count) => NonZeroUsize::new(usize::from(count.get())),
            Self::Unlimited => None,
        }
    }

    /// The count of a limited setting; `None` for unlimited.
    pub fn count(self) -> Option<u8> {
        match self {
            Self::Limited(count) => Some(count.get()),
            Self::Unlimited => None,
        }
    }
}

impl Default for TransferLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

// Wire: "unlimited" or the count as an integer.
impl Serialize for TransferLimit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Limited(count) => serializer.serialize_u8(count.get()),
            Self::Unlimited => serializer.serialize_str("unlimited"),
        }
    }
}

impl<'de> Deserialize<'de> for TransferLimit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Wire::<u64, u64>::read(
            deserializer,
            Some("unlimited"),
            "\"unlimited\" or a count from 1 to 64",
        )? {
            Wire::Keyword => Ok(Self::Unlimited),
            Wire::Scalar(count) | Wire::Table(count) => u8::try_from(count)
                .ok()
                .and_then(Self::limited)
                .ok_or_else(|| {
                    serde::de::Error::custom("a transfer limit is a count from 1 to 64")
                }),
        }
    }
}

wire_json_schema!(TransferLimit, Some("unlimited"), u8);

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        transfer_limit: TransferLimit,
    }

    fn read(text: &str) -> Result<TransferLimit, toml::de::Error> {
        toml::from_str::<Holder>(text).map(|holder| holder.transfer_limit)
    }

    #[test]
    fn the_default_is_five_at_once() {
        assert_eq!(TransferLimit::default().count(), Some(5));
        assert_eq!(TransferLimit::default().cap(), NonZeroUsize::new(5));
    }

    #[test]
    fn a_count_and_unlimited_round_trip_through_toml() {
        for limit in [
            TransferLimit::limited(1).unwrap(),
            TransferLimit::limited(64).unwrap(),
            TransferLimit::Unlimited,
        ] {
            let text = toml::to_string(&Holder {
                transfer_limit: limit,
            })
            .unwrap();
            assert_eq!(read(&text).unwrap(), limit, "{text}");
        }
        assert_eq!(read("transfer_limit = 7").unwrap().count(), Some(7));
        assert_eq!(
            read("transfer_limit = \"unlimited\"").unwrap(),
            TransferLimit::Unlimited
        );
    }

    #[test]
    fn a_count_outside_one_to_sixty_four_is_refused() {
        for text in [
            "transfer_limit = 0",
            "transfer_limit = 65",
            "transfer_limit = 300",
            "transfer_limit = -1",
            "transfer_limit = \"many\"",
        ] {
            assert!(read(text).is_err(), "{text}");
        }
        assert_eq!(TransferLimit::limited(0), None);
        assert_eq!(TransferLimit::limited(65), None);
    }

    #[test]
    fn unlimited_has_no_cap() {
        assert_eq!(TransferLimit::Unlimited.cap(), None);
        assert_eq!(TransferLimit::Unlimited.count(), None);
    }
}
