//! Which vault entries the stored protocol profiles hold, for the vault's "still used by" list.
//!
//! The scan reads stored units, not resolved values: a profile is the holder, and the sessions
//! that inherit its credential are not enumerated.

use std::io;
use std::path::Path;

use super::defaults::ProtocolDefaultsStore;
use super::kinds::ProtocolKind;
use crate::model::{
    CredentialRef, FtpProtocolProfile, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfile,
    ProtocolProfileId, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
    SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};
use crate::profiles::MAX_BACKUPS;
use crate::profiles::defaults::DefaultFor;
use crate::storage::TypedStore;

/// A stored protocol profile and the vault entries it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileHolder {
    pub protocol: ProfileProtocol,
    pub id: ProtocolProfileId,
    pub name: String,
    /// The profile is the default of its protocol.
    pub is_default: bool,
    /// Its credential, the credential of its connect-through hop, the logins of its dynamic
    /// forwards and the credential of its RD Gateway.
    pub credentials: Vec<CredentialRef>,
}

impl ProfileHolder {
    pub fn holds(&self, id: CredentialRef) -> bool {
        self.credentials.contains(&id)
    }

    /// The quoted name, with a mark for a default profile: `"Prod SSH" (default for SSH)`.
    pub fn quoted_name(&self) -> String {
        if self.is_default {
            format!("\"{}\" (default for {})", self.name, self.protocol.label())
        } else {
            format!("\"{}\"", self.name)
        }
    }
}

/// The vault entries held by the stored protocol profiles of every kind.
pub struct ProtocolProfileUses;

impl ProtocolProfileUses {
    /// Every stored profile of the nine kinds. A kind with no folder has no profiles; a
    /// profile file that cannot be read is an error, since it might hold the entry. Nothing is
    /// created for a kind that was never used.
    pub fn scan(data_root: &Path) -> io::Result<Vec<ProfileHolder>> {
        let mut holders = Vec::new();
        scan_kind::<SshProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<SftpProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<ScpProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<TelnetProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<SerialProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<RdpProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<VncProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<FtpProtocolProfile>(data_root, &mut holders)?;
        scan_kind::<LocalShellProtocolProfile>(data_root, &mut holders)?;
        Ok(holders)
    }
}

fn scan_kind<P>(data_root: &Path, holders: &mut Vec<ProfileHolder>) -> io::Result<()>
where
    P: ProtocolKind + ProtocolProfile,
{
    if !data_root.join(P::KIND_DIR).try_exists()? {
        return Ok(());
    }
    let store = TypedStore::<P>::open(data_root, MAX_BACKUPS)?;
    let defaults = <ProtocolDefaultsStore as DefaultFor<P>>::open_for(data_root)?;
    let default = DefaultFor::<P>::get(&defaults);
    for id in store.list()? {
        let loaded = store.load(id).map_err(io::Error::other)?;
        let profile = loaded.value();
        holders.push(ProfileHolder {
            protocol: P::PROTOCOL,
            id: profile.profile_id(),
            name: profile.profile_name().to_owned(),
            is_default: default == Some(id),
            credentials: profile.credentials(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CredentialChoice, PortForwardSpec, ProxyChoice, ProxyRef, SocksVersion};
    use crate::storage::StoredEntity;

    fn credential(n: u128) -> CredentialRef {
        CredentialRef(uuid::Uuid::from_u128(n))
    }

    fn dynamic(socks_auth_required: bool, credential: Option<CredentialRef>) -> PortForwardSpec {
        PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".to_owned(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required,
            credential,
        }
    }

    fn save<P: ProtocolKind>(root: &Path, profile: &P) {
        TypedStore::<P>::open(root, MAX_BACKUPS)
            .expect("open")
            .save(profile)
            .expect("save");
    }

    /// Saves one profile of `$ty` per case: its own credential, an HTTP hop credential, a SOCKS
    /// hop credential (when the kind connects through a hop), a dynamic forward credential (when
    /// it forwards) and one that holds nothing; the held entry is `id`. A kind without a login
    /// group stores only the one that holds nothing.
    macro_rules! cases {
        ($root:expr, $ty:ident, no_login) => {{
            save($root, &$ty::empty("none".to_owned()));
            Vec::<&str>::new()
        }};
        ($root:expr, $id:expr, $ty:ident, hops: $hops:tt, forwards: $forwards:tt) => {{
            let mut own = $ty::empty("own".to_owned());
            own.login.credential = Some(CredentialChoice::Use($id));
            save($root, &own);
            #[allow(unused_mut)]
            let mut held = vec!["own"];
            cases!(@hop $root, $id, $ty, $hops, held);
            cases!(@forward $root, $id, $ty, $forwards, held);
            let mut none = $ty::empty("none".to_owned());
            none.login.credential = Some(CredentialChoice::None);
            save($root, &none);
            held
        }};
        (@hop $root:expr, $id:expr, $ty:ident, true, $held:ident) => {
            let mut http = $ty::empty("http".to_owned());
            http.connect_through.connect_through =
                Some(ProxyChoice::Via(ProxyRef::http("proxy.example", 3128, Some($id))));
            save($root, &http);
            let mut socks = $ty::empty("socks".to_owned());
            socks.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::Socks {
                host: "proxy.example".to_owned(),
                port: 1080,
                credential: Some($id),
                username: None,
                version: SocksVersion::default(),
            }));
            save($root, &socks);
            $held.extend(["http", "socks"]);
        };
        (@hop $root:expr, $id:expr, $ty:ident, false, $held:ident) => {};
        (@forward $root:expr, $id:expr, $ty:ident, true, $held:ident) => {
            let mut forward = $ty::empty("forward".to_owned());
            forward.ssh_extras.forwards = Some(vec![dynamic(true, Some($id))]);
            save($root, &forward);
            let mut unused = $ty::empty("forward without login".to_owned());
            unused.ssh_extras.forwards = Some(vec![dynamic(false, Some($id))]);
            save($root, &unused);
            $held.push("forward");
        };
        (@forward $root:expr, $id:expr, $ty:ident, false, $held:ident) => {};
    }

    fn holding(
        holders: &[ProfileHolder],
        protocol: ProfileProtocol,
        id: CredentialRef,
    ) -> Vec<String> {
        let mut names: Vec<String> = holders
            .iter()
            .filter(|holder| holder.protocol == protocol && holder.holds(id))
            .map(|holder| holder.name.clone())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn every_kind_lists_each_unit_that_holds_the_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let id = credential(7);
        let mut expected = Vec::new();
        macro_rules! kind {
            ($ty:ident, $protocol:ident, no_login) => {
                expected.push((ProfileProtocol::$protocol, cases!(root, $ty, no_login)));
            };
            ($ty:ident, $protocol:ident, $hops:tt, $forwards:tt) => {
                expected.push((
                    ProfileProtocol::$protocol,
                    cases!(root, id, $ty, hops: $hops, forwards: $forwards),
                ));
            };
        }
        kind!(SshProtocolProfile, Ssh, true, true);
        kind!(SftpProtocolProfile, Sftp, true, false);
        kind!(ScpProtocolProfile, Scp, true, false);
        kind!(TelnetProtocolProfile, Telnet, true, false);
        kind!(SerialProtocolProfile, Serial, false, false);
        kind!(RdpProtocolProfile, Rdp, true, false);
        kind!(VncProtocolProfile, Vnc, true, false);
        kind!(FtpProtocolProfile, Ftp, true, false);
        kind!(LocalShellProtocolProfile, LocalShell, no_login);
        assert_eq!(expected.len(), ProfileProtocol::ALL.len());

        let holders = ProtocolProfileUses::scan(root).expect("scan");
        for (protocol, mut held) in expected {
            held.sort_unstable();
            assert_eq!(holding(&holders, protocol, id), held, "{protocol:?}");
            let stored = holders.iter().filter(|h| h.protocol == protocol).count();
            assert!(
                stored > held.len(),
                "{protocol:?} also stores profiles that hold nothing"
            );
        }
        assert!(holding(&holders, ProfileProtocol::Ssh, credential(8)).is_empty());
    }

    #[test]
    fn only_a_gateway_with_a_vault_entry_holds_it() {
        use crate::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let id = credential(9);
        let gateway = |credential| {
            Some(RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example.com".to_owned(),
                port: None,
                credential,
                usage: Default::default(),
                transport: Default::default(),
            }))
        };
        for (name, choice) in [
            ("vault", gateway(GatewayCredential::Use(id))),
            (
                "other entry",
                gateway(GatewayCredential::Use(credential(10))),
            ),
            ("shared", gateway(GatewayCredential::SameAsSession)),
            ("asks", gateway(GatewayCredential::Ask)),
            ("direct", Some(RdpGatewayChoice::None)),
            ("inherits", None),
        ] {
            let mut profile = RdpProtocolProfile::empty(name.to_owned());
            profile.rdp.gateway = choice;
            save(root, &profile);
        }

        let holders = ProtocolProfileUses::scan(root).expect("scan");

        assert_eq!(holding(&holders, ProfileProtocol::Rdp, id), ["vault"]);
        assert_eq!(holders.len(), 6);
    }

    #[test]
    fn a_default_profile_is_marked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let mut profile = RdpProtocolProfile::empty("Prod RDP".to_owned());
        profile.login.credential = Some(CredentialChoice::Use(credential(1)));
        save(root, &profile);
        let mut other = RdpProtocolProfile::empty("Other".to_owned());
        other.login.credential = Some(CredentialChoice::Use(credential(1)));
        save(root, &other);
        let mut defaults =
            <ProtocolDefaultsStore as DefaultFor<RdpProtocolProfile>>::open_for(root)
                .expect("open defaults");
        DefaultFor::<RdpProtocolProfile>::set(&mut defaults, Some(profile.id))
            .expect("set default");

        let holders = ProtocolProfileUses::scan(root).expect("scan");
        let mut names: Vec<String> = holders.iter().map(ProfileHolder::quoted_name).collect();
        names.sort();
        assert_eq!(names, [r#""Other""#, r#""Prod RDP" (default for RDP)"#]);
    }

    #[test]
    fn a_missing_folder_is_no_profiles_and_creates_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            ProtocolProfileUses::scan(dir.path())
                .expect("scan")
                .is_empty()
        );
        assert_eq!(std::fs::read_dir(dir.path()).expect("read").count(), 0);
    }

    #[test]
    fn an_empty_kind_folder_is_no_profiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        drop(TypedStore::<VncProtocolProfile>::open(dir.path(), MAX_BACKUPS).expect("open"));
        assert!(
            ProtocolProfileUses::scan(dir.path())
                .expect("scan")
                .is_empty()
        );
    }

    #[test]
    fn an_unreadable_profile_file_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let profile = ScpProtocolProfile::empty("Broken".to_owned());
        save(dir.path(), &profile);
        let file = dir
            .path()
            .join(ScpProtocolProfile::KIND_DIR)
            .join(format!("{}.toml", profile.id.0));
        std::fs::write(&file, "not [valid toml").expect("damage");
        assert!(ProtocolProfileUses::scan(dir.path()).is_err());
    }
}
