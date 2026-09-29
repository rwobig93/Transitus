use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::key::{KEY_LEN, KeyMaterial};

/// Salt length for every Argon2id derivation; stored in the header next to the parameters.
pub(crate) const SALT_LEN: usize = 16;

/// Argon2id cost parameters. They are stored in every master-password key slot's header, so
/// raising [`KdfParams::RECOMMENDED`] later only affects newly wrapped slots and never breaks
/// an existing vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// m=64 MiB, t=3, p=1: above both OWASP minimums (m=19 MiB/t=2 and m=46 MiB/t=1), which
    /// are floors, not targets. Calibrated 2026-09 (release build, desktop x86_64): 19/2
    /// ~12 ms, 46/1 ~18 ms, 64/3 ~67 ms. The vault unlocks about once per session, so
    /// spending ~4x the 46/1 cost per guess stays well under a second even on hardware 10x
    /// slower. Memory matches RFC 9106's memory-constrained recommendation (64 MiB, t=3);
    /// `p=1` because the `argon2` crate runs lanes sequentially without its `parallel`
    /// feature, so extra lanes would add latency without adding attacker cost. Re-run
    /// `kdf::tests::calibrate` before changing.
    pub const RECOMMENDED: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// Upper bounds applied to parameters read from an (untrusted) header before any work is
    /// done, so a tampered header cannot force an oversized or long-running derivation:
    /// 4x the recommended memory and about 3x its passes still validate.
    const MAX_M_COST_KIB: u32 = 256 * 1024;
    const MAX_T_COST: u32 = 10;
    const MAX_P_COST: u32 = 16;

    pub(crate) fn validate(&self) -> Result<()> {
        let in_bounds = (1..=Self::MAX_P_COST).contains(&self.p_cost)
            && (1..=Self::MAX_T_COST).contains(&self.t_cost)
            && (8 * self.p_cost..=Self::MAX_M_COST_KIB).contains(&self.m_cost_kib);
        if in_bounds {
            Ok(())
        } else {
            Err(VaultError::MalformedHeader("KDF parameters out of bounds"))
        }
    }

    /// Derives a 256-bit key from `password` and `salt` directly into locked key memory.
    /// The Argon2 block memory holds password-derived state and `argon2`'s own allocation is
    /// freed without zeroing, so the blocks live in a buffer zeroized on drop instead.
    pub(crate) fn derive(&self, password: &[u8], salt: &[u8; SALT_LEN]) -> Result<KeyMaterial> {
        self.validate()?;
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|err| VaultError::Kdf(err.to_string()))?;
        let mut blocks = Zeroizing::new(vec![Block::new(); params.block_count()]);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        KeyMaterial::fill_with(|out| {
            argon2
                .hash_password_into_with_memory(password, salt, out, blocks.as_mut_slice())
                .map_err(|err| VaultError::Kdf(err.to_string()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_cost_kib: 8,
        t_cost: 1,
        p_cost: 1,
    };

    #[test]
    fn recommended_params_meet_owasp_minimums_and_bounds() {
        let p = KdfParams::RECOMMENDED;
        p.validate().expect("recommended params are in bounds");
        let owasp_19 = p.m_cost_kib >= 19 * 1024 && p.t_cost >= 2;
        let owasp_46 = p.m_cost_kib >= 46 * 1024 && p.t_cost >= 1;
        assert!(owasp_19 || owasp_46);
        assert_eq!(p.p_cost, 1);
    }

    #[test]
    fn derivation_is_deterministic_and_salt_and_password_sensitive() {
        let salt = [1u8; SALT_LEN];
        let a = FAST.derive(b"correct horse", &salt).expect("derive");
        let b = FAST.derive(b"correct horse", &salt).expect("derive");
        let c = FAST.derive(b"correct horsf", &salt).expect("derive");
        let d = FAST
            .derive(b"correct horse", &[2u8; SALT_LEN])
            .expect("derive");

        assert!(a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        assert!(!a.ct_eq(&d));
    }

    #[test]
    fn out_of_bounds_params_are_rejected_before_deriving() {
        let too_much_memory = KdfParams {
            m_cost_kib: u32::MAX,
            ..FAST
        };
        let too_many_passes = KdfParams {
            t_cost: 1000,
            ..FAST
        };
        let zero_lanes = KdfParams { p_cost: 0, ..FAST };

        for params in [too_much_memory, too_many_passes, zero_lanes] {
            assert!(matches!(
                params.derive(b"pw", &[0; SALT_LEN]),
                Err(VaultError::MalformedHeader(_))
            ));
        }
    }

    #[test]
    fn bounds_cap_memory_at_256_mib_and_passes_at_10() {
        let at_limit = KdfParams {
            m_cost_kib: 256 * 1024,
            t_cost: 10,
            p_cost: 1,
        };
        at_limit.validate().expect("limits are inclusive");
        for over in [
            KdfParams {
                m_cost_kib: 256 * 1024 + 1,
                ..at_limit
            },
            KdfParams {
                t_cost: 11,
                ..at_limit
            },
        ] {
            assert!(matches!(
                over.validate(),
                Err(VaultError::MalformedHeader(_))
            ));
        }
    }

    /// Calibration aid, not a correctness test: `cargo test -p transitus-vault --release --
    /// --ignored calibrate --nocapture` prints unlock latency for both OWASP options.
    #[test]
    #[ignore = "timing report for manual Argon2 calibration; run in --release"]
    fn calibrate() {
        let owasp_19 = KdfParams {
            m_cost_kib: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
        };
        let owasp_46 = KdfParams {
            m_cost_kib: 46 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        for params in [owasp_19, owasp_46, KdfParams::RECOMMENDED] {
            let start = std::time::Instant::now();
            params.derive(b"password", &[0; SALT_LEN]).expect("derive");
            println!("{params:?}: {:?}", start.elapsed());
        }
    }
}
