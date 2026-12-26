use sha2::{Digest, Sha256};
use uuid::{Builder, Uuid};

/// Where an importer's ids live. Ids come from the source item's identity, so importing the
/// same source again finds its own earlier items instead of adding duplicates. The text is
/// part of the digest, so changing one re-ids every item an importer ever produced.
#[derive(Clone, Copy)]
pub(crate) struct IdNamespace(&'static str);

impl IdNamespace {
    pub(crate) const PUTTY: Self = Self("transitus-putty-import:v1");
    pub(crate) const REMMINA: Self = Self("transitus-remmina-import:v1");
    pub(crate) const SECURECRT: Self = Self("transitus-securecrt-import:v1");
    pub(crate) const SSH_CONFIG: Self = Self("transitus-sshconfig-import:v1");

    pub(crate) fn id(self, kind: &str, name: &str) -> Uuid {
        let digest = Sha256::digest(format!("{}:{kind}:{name}", self.0));
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        Builder::from_random_bytes(bytes).into_uuid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(namespace: IdNamespace, kind: &str, name: &str) -> String {
        namespace.id(kind, name).to_string()
    }

    // Values taken from the importers before the helper was shared: a change here re-ids
    // every item an earlier import wrote.
    #[test]
    fn ids_match_what_earlier_imports_wrote() {
        assert_eq!(
            id(IdNamespace::PUTTY, "folder", "PuTTY"),
            "51875df7-8c6f-4502-a3ab-12f42767ed3e"
        );
        assert_eq!(
            id(IdNamespace::REMMINA, "folder", ""),
            "c19ea606-9f57-4585-925f-e5f27e6e26e1"
        );
        assert_eq!(
            id(IdNamespace::REMMINA, "folder", "a/b"),
            "80cd8c81-5a2f-403c-b656-17cce66a1677"
        );
        assert_eq!(
            id(IdNamespace::SSH_CONFIG, "folder", ""),
            "96b0af8d-f371-4aaf-861e-0ee4939b9239"
        );
        assert_eq!(
            id(IdNamespace::SSH_CONFIG, "session", "bastion"),
            "d3531ae3-e805-4bbe-9f7b-f3b08bdd3300"
        );
        assert_eq!(
            id(IdNamespace::SECURECRT, "folder", "a\0b"),
            "deeb68fb-d3fe-41db-bd96-9f9821b778a0"
        );
        assert_eq!(
            id(IdNamespace::SECURECRT, "session", "a\0b\0c"),
            "1d6fccad-d7b0-41b6-9c3c-a789814fb76d"
        );
    }

    #[test]
    fn namespaces_kinds_and_names_give_different_ids() {
        let base = IdNamespace::PUTTY.id("session", "x");
        assert_ne!(base, IdNamespace::REMMINA.id("session", "x"));
        assert_ne!(base, IdNamespace::PUTTY.id("folder", "x"));
        assert_ne!(base, IdNamespace::PUTTY.id("session", "y"));
    }
}
