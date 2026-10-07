use std::sync::Once;

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::error::{Result, VaultError};

pub(crate) const KEY_LEN: usize = 32;

/// Page-aligned (and therefore page-sized) so each key owns its whole 4 KiB page. Memory
/// locks are per page and not reference counted, so if two keys shared a page, unlocking one
/// on drop would silently unlock the other.
#[repr(C, align(4096))]
struct KeyPage([u8; KEY_LEN]);

/// 256-bit key material in a dedicated, best-effort memory-locked heap page, zeroized on
/// drop. Wrapped in [`transitus_core::logging::Secret`] by [`crate::Dek`] and the KEK
/// providers so it also redacts in `Debug`/`Display`.
///
/// Locking (`mlock`/`VirtualLock` via the `region` crate) keeps the key out of swap. It is
/// best-effort: on failure (typically Linux `RLIMIT_MEMLOCK`, often only 64 KiB) a warning
/// is logged once per process and the key is used unlocked. Pages larger than 4 KiB (some
/// arm64 kernels) can still be shared with other allocations; the key is then locked but the
/// page may be unlocked early by a neighbour's unlock.
pub(crate) struct KeyMaterial {
    // Declared before `page` so the lock is released before the page is freed.
    _lock: Option<region::LockGuard>,
    page: Box<KeyPage>,
}

impl KeyMaterial {
    fn zeroed() -> Self {
        let page = Box::new(KeyPage([0; KEY_LEN]));
        let lock = match region::lock(page.0.as_ptr(), KEY_LEN) {
            Ok(guard) => Some(guard),
            Err(err) => {
                warn_lock_failure(&err);
                None
            }
        };
        Self { _lock: lock, page }
    }

    /// Fills a fresh locked page in place, so the key never exists outside it.
    pub(crate) fn fill_with<F>(fill: F) -> Result<Self>
    where
        F: FnOnce(&mut [u8; KEY_LEN]) -> Result<()>,
    {
        let mut key = Self::zeroed();
        fill(&mut key.page.0)?;
        Ok(key)
    }

    pub(crate) fn random() -> Result<Self> {
        Self::fill_with(|bytes| getrandom::fill(bytes).map_err(|_| VaultError::Rng))
    }

    /// Copies `bytes` into a fresh locked page; `None` unless it is exactly [`KEY_LEN`] long.
    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        let source: &[u8; KEY_LEN] = bytes.try_into().ok()?;
        Self::fill_with(|dest| {
            dest.copy_from_slice(source);
            Ok(())
        })
        .ok()
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.page.0
    }

    /// Constant-time equality.
    pub(crate) fn ct_eq(&self, other: &Self) -> bool {
        self.page.0.ct_eq(&other.page.0).into()
    }

    #[cfg(test)]
    pub(crate) fn is_memory_locked(&self) -> bool {
        self._lock.is_some()
    }
}

impl Zeroize for KeyMaterial {
    fn zeroize(&mut self) {
        self.page.0.zeroize();
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

fn warn_lock_failure(err: &region::Error) {
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        tracing::warn!(
            error = %err,
            "could not lock vault key memory; keys may be swapped to disk (on Linux, raise RLIMIT_MEMLOCK)"
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_key_owns_a_page_aligned_buffer() {
        let a = KeyMaterial::random().expect("random");
        let b = KeyMaterial::random().expect("random");

        for key in [&a, &b] {
            assert_eq!(key.as_bytes().as_ptr() as usize % 4096, 0);
        }
        assert!(!a.ct_eq(&b), "two random keys must differ");
        // Locking is best-effort; creation must succeed either way.
        let _ = a.is_memory_locked();
    }

    #[test]
    fn ct_eq_compares_every_byte() {
        let key = KeyMaterial::from_slice(&[5u8; KEY_LEN]).expect("key");
        let same = KeyMaterial::from_slice(&[5u8; KEY_LEN]).expect("key");
        assert!(key.ct_eq(&same));

        for at in [0, KEY_LEN / 2, KEY_LEN - 1] {
            let mut bytes = [5u8; KEY_LEN];
            bytes[at] ^= 0x80;
            let other = KeyMaterial::from_slice(&bytes).expect("key");
            assert!(!key.ct_eq(&other), "difference at byte {at}");
        }
    }

    #[test]
    fn from_slice_rejects_wrong_lengths() {
        assert!(KeyMaterial::from_slice(&[0u8; 31]).is_none());
        assert!(KeyMaterial::from_slice(&[0u8; 33]).is_none());
        let key = KeyMaterial::from_slice(&[7u8; KEY_LEN]).expect("exact length");
        assert_eq!(key.as_bytes(), &[7u8; KEY_LEN]);
    }

    #[test]
    fn zeroize_clears_the_key_in_place() {
        let mut key = KeyMaterial::from_slice(&[0xAB; KEY_LEN]).expect("key");
        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; KEY_LEN]);
    }
}
