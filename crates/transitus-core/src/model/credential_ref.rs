use crate::model::id_type;

id_type!(
    CredentialRef,
    "Opaque reference into the vault (2-4) by entry id; never holds secret \
     material - only 2-4's vault storage resolves this to a decrypted \
     credential.",
    schema "VaultId",
    "Id of a vault entry; never the secret itself."
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_json() {
        let original = CredentialRef::random();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: CredentialRef = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }
}
