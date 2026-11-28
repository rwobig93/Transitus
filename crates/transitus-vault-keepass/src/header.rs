//! Bounds on the key derivation cost a KDBX header asks for. The keepass crate hands the
//! header's memory, iteration and parallelism values straight to the KDF, so a hostile file
//! could otherwise exhaust memory or run for hours before any key check happens.

const SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5];
const PREAMBLE_LEN: usize = 12;

/// A KeePass 1 (KDB) file has the same first four bytes, a different version id, and a fixed
/// header whose AES transform rounds are a u32 at a fixed offset.
const KDB_SIGNATURE: [u8; 8] = [0x03, 0xD9, 0xA2, 0x9A, 0x65, 0xFB, 0x4B, 0xB5];
const KDB_TRANSFORM_ROUNDS_OFFSET: usize = 120;

/// Outer header field ids.
const KDBX3_TRANSFORM_ROUNDS: u8 = 6;
const KDBX4_KDF_PARAMETERS: u8 = 11;
const END_OF_HEADER: u8 = 0;

/// `VariantDictionary` value types the KDF parameters use.
const TYPE_UINT32: u8 = 0x04;
const TYPE_UINT64: u8 = 0x05;

/// Upper bounds on the KDF parameters a database may ask for.
pub(crate) struct KdfLimits {
    memory_bytes: u64,
    argon2_iterations: u64,
    parallelism: u64,
    aes_rounds: u64,
}

impl KdfLimits {
    const PRODUCTION: Self = Self {
        memory_bytes: 1 << 30,
        argon2_iterations: 10_000,
        parallelism: 16,
        aes_rounds: 1 << 30,
    };

    /// Bounds small enough to fuzz with: a derivation that passes takes milliseconds.
    #[cfg(feature = "fuzzing")]
    pub(crate) const FUZZING: Self = Self {
        memory_bytes: 1 << 22,
        argon2_iterations: 4,
        parallelism: 4,
        aes_rounds: 10_000,
    };

    /// Whether the KDB, KDBX3 or KDBX4 header in `data` stays within the bounds. A header that
    /// cannot be read this far is accepted here: the parser rejects it before deriving a key.
    pub(crate) fn allows(data: &[u8]) -> bool {
        Self::PRODUCTION.permits(data)
    }

    /// [`Self::allows`] against these bounds.
    pub(crate) fn permits(&self, data: &[u8]) -> bool {
        self.check(data).unwrap_or(true)
    }

    /// `None` when the header ends before the KDF parameters could be read.
    fn check(&self, data: &[u8]) -> Option<bool> {
        if data.get(..8)? == KDB_SIGNATURE {
            let rounds = u32::from_le_bytes(
                data.get(KDB_TRANSFORM_ROUNDS_OFFSET..)?
                    .get(..4)?
                    .try_into()
                    .ok()?,
            );
            return Some(u64::from(rounds) <= self.aes_rounds);
        }
        if data.get(..8)? != SIGNATURE {
            return None;
        }
        let major = u16::from_le_bytes(data.get(10..12)?.try_into().ok()?);
        let wide = match major {
            3 => false,
            4 => true,
            _ => return None,
        };
        let mut rest = data.get(PREAMBLE_LEN..)?;
        loop {
            let id = *rest.first()?;
            let (len, body) = if wide {
                let len = u32::from_le_bytes(rest.get(1..5)?.try_into().ok()?);
                (usize::try_from(len).ok()?, rest.get(5..)?)
            } else {
                let len = u16::from_le_bytes(rest.get(1..3)?.try_into().ok()?);
                (usize::from(len), rest.get(3..)?)
            };
            let value = body.get(..len)?;
            match (id, wide) {
                (KDBX3_TRANSFORM_ROUNDS, false) => {
                    let rounds = u64::from_le_bytes(value.try_into().ok()?);
                    return Some(rounds <= self.aes_rounds);
                }
                (KDBX4_KDF_PARAMETERS, true) => return self.dictionary_within_bounds(value),
                (END_OF_HEADER, _) => return Some(true),
                _ => {}
            }
            rest = body.get(len..)?;
        }
    }

    /// Reads a `VariantDictionary`: a u16 version, then entries of type, key length, key,
    /// value length and value until a zero type.
    fn dictionary_within_bounds(&self, mut rest: &[u8]) -> Option<bool> {
        rest = rest.get(2..)?;
        loop {
            let kind = *rest.first()?;
            if kind == 0 {
                return Some(true);
            }
            let key_len = Self::length(rest.get(1..5)?)?;
            let key = rest.get(5..)?.get(..key_len)?;
            let after_key = rest.get(5 + key_len..)?;
            let value_len = Self::length(after_key.get(..4)?)?;
            let value = after_key.get(4..)?.get(..value_len)?;
            let number = match (kind, value.len()) {
                (TYPE_UINT32, 4) => Some(u64::from(u32::from_le_bytes(value.try_into().ok()?))),
                (TYPE_UINT64, 8) => Some(u64::from_le_bytes(value.try_into().ok()?)),
                _ => None,
            };
            if let Some(number) = number {
                let limit = match key {
                    b"M" => self.memory_bytes,
                    b"I" => self.argon2_iterations,
                    b"P" => self.parallelism,
                    b"R" => self.aes_rounds,
                    _ => u64::MAX,
                };
                if number > limit {
                    return Some(false);
                }
            }
            rest = after_key.get(4 + value_len..)?;
        }
    }

    fn length(bytes: &[u8]) -> Option<usize> {
        usize::try_from(i32::from_le_bytes(bytes.try_into().ok()?)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(kind: u8, key: &str, value: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend((key.len() as i32).to_le_bytes());
        out.extend(key.as_bytes());
        out.extend((value.len() as i32).to_le_bytes());
        out.extend(value);
        out
    }

    fn kdbx4(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut dictionary = vec![0x00, 0x01];
        entries.iter().for_each(|e| dictionary.extend(e));
        dictionary.push(0);
        let mut data = SIGNATURE.to_vec();
        data.extend([0, 0, 4, 0]);
        data.push(KDBX4_KDF_PARAMETERS);
        data.extend((dictionary.len() as u32).to_le_bytes());
        data.extend(dictionary);
        data.extend([END_OF_HEADER, 0, 0, 0, 0]);
        data
    }

    fn argon2(memory: u64, iterations: u64, parallelism: u32) -> Vec<u8> {
        kdbx4(&[
            entry(TYPE_UINT64, "M", &memory.to_le_bytes()),
            entry(TYPE_UINT64, "I", &iterations.to_le_bytes()),
            entry(TYPE_UINT32, "P", &parallelism.to_le_bytes()),
        ])
    }

    fn kdbx3(rounds: u64) -> Vec<u8> {
        let mut data = SIGNATURE.to_vec();
        data.extend([1, 0, 3, 0]);
        data.extend([2, 16, 0]);
        data.extend([0; 16]);
        data.extend([KDBX3_TRANSFORM_ROUNDS, 8, 0]);
        data.extend(rounds.to_le_bytes());
        data.extend([END_OF_HEADER, 0, 0]);
        data
    }

    #[test]
    fn legitimate_headers_are_allowed() {
        assert!(KdfLimits::allows(&argon2(64 << 20, 10, 2)));
        assert!(KdfLimits::allows(&kdbx3(6_000_000)));
    }

    #[test]
    fn oversized_argon2_parameters_are_refused() {
        assert!(!KdfLimits::allows(&argon2(1 << 40, 10, 2)));
        assert!(!KdfLimits::allows(&argon2(64 << 20, 1 << 32, 2)));
        assert!(!KdfLimits::allows(&argon2(64 << 20, 10, 255)));
    }

    #[test]
    fn oversized_aes_rounds_are_refused() {
        assert!(!KdfLimits::allows(&kdbx3(1 << 40)));
        assert!(!KdfLimits::allows(&kdbx4(&[entry(
            TYPE_UINT64,
            "R",
            &(1u64 << 40).to_le_bytes()
        )])));
    }

    fn kdb(rounds: u32) -> Vec<u8> {
        let mut data = KDB_SIGNATURE.to_vec();
        data.resize(KDB_TRANSFORM_ROUNDS_OFFSET, 0);
        data.extend(rounds.to_le_bytes());
        data
    }

    #[test]
    fn kdb_transform_rounds_are_bounded() {
        assert!(KdfLimits::allows(&kdb(50_000)));
        assert!(KdfLimits::allows(&kdb(1 << 30)));
        assert!(!KdfLimits::allows(&kdb((1 << 30) + 1)));
        assert!(!KdfLimits::allows(&kdb(u32::MAX)));
    }

    #[test]
    fn unreadable_headers_are_left_to_the_parser() {
        assert!(KdfLimits::allows(b"not a database"));
        assert!(KdfLimits::allows(&argon2(1 << 40, 10, 2)[..20]));
    }
}
