use std::collections::HashSet;

use uuid::Uuid;

use super::*;
use crate::model::{
    CredentialChoice, FtpSecurity, RdpGatewayChoice, SocksVersion, VncSecurityPreference,
};
use crate::profiles::protocol::resolve::tests::blank;
use crate::profiles::protocol::resolve::{Layer, profile_of};
use crate::profiles::protocol::{PolicyBaseline, TagCredentials};

use ProfileProtocol::{Ftp, LocalShell, Rdp, Scp, Serial, Sftp, Ssh, Telnet, Vnc};
use Protection::{Checked, Unchecked};

const OWN: u128 = 1;
const OTHER: u128 = 2;
const INHERITED: u128 = 3;

fn entry(n: u128) -> CredentialRef {
    CredentialRef(Uuid::from_u128(n))
}

/// The stored sessions and profiles a change is measured against.
struct Data {
    sessions: SessionSnapshot,
    profiles: ProtocolProfileSet,
}

impl Data {
    fn new() -> Self {
        Self {
            sessions: SessionSnapshot::default(),
            profiles: ProtocolProfileSet::new(&PolicyBaseline::default()),
        }
    }

    fn with_session(mut self, session: &Session) -> Self {
        self.sessions.record(session);
        self
    }

    fn with_profile(mut self, profile: &ProfileLayer) -> Self {
        self.profiles.insert(profile.clone());
        self
    }

    fn with_default(self, profile: &ProfileLayer) -> Self {
        let mut data = self.with_profile(profile);
        data.profiles
            .set_default(profile.protocol(), Some(profile.id()));
        data
    }

    fn with_tags(mut self, tags: TagCredentials) -> Self {
        self.profiles = self.profiles.with_tag_credentials(tags);
        self
    }

    fn added(&self, change: ReachChange<'_>) -> Added {
        CredentialReach::added(&change, &self.sessions, &self.profiles)
    }

    fn saving(&self, session: &Session) -> Added {
        self.added(ReachChange::Connect(ConnectChange::Session(session)))
    }

    fn saving_profile(&self, profile: &ProfileLayer) -> Added {
        self.added(ReachChange::Connect(ConnectChange::Profile(profile)))
    }

    fn selecting(&self, protocol: ProfileProtocol, profile: Option<&ProfileLayer>) -> Added {
        self.added(ReachChange::Connect(ConnectChange::Default {
            protocol,
            profile: profile.map(ProfileLayer::id),
        }))
    }
}

/// A use as `(entry, where, protection)`; the entry `None` stands for a login not set yet.
type Seen = (Option<u128>, Option<String>, Protection);

fn seen(added: &Added) -> Vec<Seen> {
    added
        .uses
        .iter()
        .map(|used| {
            (
                used.credential.map(|id| id.0.as_u128()),
                used.destination.as_ref().map(ToString::to_string),
                used.protection,
            )
        })
        .collect()
}

fn at(n: u128, place: &str, protection: Protection) -> Seen {
    (Some(n), Some(place.to_owned()), protection)
}

/// A session of `protocol`; an FTP one without TLS.
fn session(protocol: ProfileProtocol, host: &str, login: Option<u128>) -> Session {
    let mut session = blank(protocol);
    if let crate::model::ProtocolConfig::Ftp(ftp) = &mut session.protocol {
        ftp.security = Some(FtpSecurity::Plain);
    }
    set_host(&mut session, host);
    set_login(&mut session, login.map(|n| CredentialChoice::Use(entry(n))));
    session
}

fn set_host(session: &mut Session, to: &str) {
    use crate::model::ProtocolConfig as P;
    let host = match &mut session.protocol {
        P::Ssh(c) | P::Sftp(c) | P::Scp(c) => &mut c.host,
        P::Telnet(c) => &mut c.host,
        P::Rdp(c) => &mut c.host,
        P::Vnc(c) => &mut c.host,
        P::Ftp(c) => &mut c.host,
        P::Serial(_) | P::LocalShell(_) => return,
    };
    to.clone_into(host);
}

fn set_login(session: &mut Session, login: Option<CredentialChoice>) {
    if let Some(unit) = session.protocol.credential_mut() {
        *unit = login;
    }
}

fn set_hop(session: &mut Session, hop: Option<ProxyChoice>) {
    *session
        .protocol
        .proxy_mut()
        .expect("connects through a hop") = hop;
}

fn set_gateway(session: &mut Session, gateway: Option<RdpGatewayChoice>) {
    use crate::model::ProtocolConfig as P;
    let P::Rdp(rdp) = &mut session.protocol else {
        panic!("not an RDP session");
    };
    rdp.gateway = gateway;
}

fn tagged(mut session: Session, tags: &[&str]) -> Session {
    session.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
    session
}

fn naming(mut session: Session, profile: &ProfileLayer) -> Session {
    session.protocol_profile = Some(profile.id());
    session
}

/// A profile of `protocol`; an FTP one without TLS.
fn profile(protocol: ProfileProtocol, set: impl FnOnce(&mut Layer)) -> ProfileLayer {
    let mut layer = Layer::default();
    layer.ftp.security = Some(FtpSecurity::Plain);
    set(&mut layer);
    profile_of(protocol, "P", &layer)
}

/// `profile` with other units, under the same id.
fn edited(from: &ProfileLayer, set: impl FnOnce(&mut Layer)) -> ProfileLayer {
    from.clone().edited(set)
}

fn login(layer: &mut Layer, n: u128) {
    layer.login.credential = Some(CredentialChoice::Use(entry(n)));
}

fn with_login(protocol: ProfileProtocol, n: u128) -> ProfileLayer {
    profile(protocol, |layer| login(layer, n))
}

fn gateway(host: &str, credential: GatewayCredential) -> Option<RdpGatewayChoice> {
    Some(RdpGatewayChoice::Via(RdpGateway {
        host: host.to_owned(),
        port: None,
        credential,
        usage: Default::default(),
        transport: Default::default(),
    }))
}

fn http_proxy(host: &str, login: Option<u128>) -> Option<ProxyChoice> {
    Some(ProxyRef::http(host, 3128, login.map(entry)).into())
}

fn socks_proxy(host: &str, login: Option<u128>) -> Option<ProxyChoice> {
    Some(ProxyChoice::Via(ProxyRef::Socks {
        host: host.to_owned(),
        port: 1080,
        credential: login.map(entry),
        username: None,
        version: SocksVersion::default(),
    }))
}

fn socks_forward(n: u128) -> Vec<PortForwardSpec> {
    vec![PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".to_owned(),
        bind_port: 1080,
        allow_non_loopback_bind: false,
        socks_auth_required: true,
        credential: Some(entry(n)),
    }]
}

fn tag_entry(n: u128, tags: &[&str]) -> TaggedCredential {
    TaggedCredential {
        id: entry(n),
        label: Some(format!("entry {n}")),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

#[test]
fn a_new_credential_and_a_new_host_port_or_protocol_are_additions() {
    let stored = session(Ssh, "a.example", Some(OWN));
    let data = Data::new().with_session(&stored);

    let new = session(Ssh, "a.example", Some(OWN));
    assert_eq!(
        seen(&data.saving(&new)),
        [at(OWN, "a.example:22", Checked)],
        "another session"
    );
    let mut other = stored.clone();
    set_login(&mut other, Some(CredentialChoice::Use(entry(OTHER))));
    assert_eq!(
        seen(&data.saving(&other)),
        [at(OTHER, "a.example:22", Checked)]
    );
    let mut moved = stored.clone();
    set_host(&mut moved, "b.example");
    assert_eq!(
        seen(&data.saving(&moved)),
        [at(OWN, "b.example:22", Checked)]
    );
    let mut port = stored.clone();
    port.protocol.ssh_mut().expect("ssh").port = Some(2222);
    assert_eq!(
        seen(&data.saving(&port)),
        [at(OWN, "a.example:2222", Checked)]
    );
    let mut protocol = session(Sftp, "a.example", Some(OWN));
    protocol.id = stored.id;
    assert_eq!(
        seen(&data.saving(&protocol)),
        [at(OWN, "a.example:22", Checked)]
    );
}

#[test]
fn an_unchanged_login_and_host_with_other_edits_adds_nothing() {
    let stored = session(Ftp, "a.example", Some(OWN));
    let data = Data::new().with_session(&stored);
    let mut next = tagged(stored, &["lab"]);
    next.name = "renamed".to_owned();
    next.notes = "moved to rack 4".to_owned();
    let crate::model::ProtocolConfig::Ftp(ftp) = &mut next.protocol else {
        panic!("an FTP session");
    };
    ftp.passive = Some(false);
    ftp.username = Some("alice".to_owned());

    assert!(data.saving(&next).is_empty());
}

#[test]
fn host_case_and_an_explicit_default_port_are_the_same_destination() {
    let stored = session(Ssh, "a.example", Some(OWN));
    let data = Data::new().with_session(&stored);
    let mut next = stored;
    set_host(&mut next, " A.Example ");
    next.protocol.ssh_mut().expect("ssh").port = Some(22);

    assert!(data.saving(&next).is_empty());
}

#[test]
fn removing_a_credential_adds_nothing() {
    let mut stored = session(Rdp, "a.example", Some(OWN));
    set_gateway(
        &mut stored,
        gateway("gw.example", GatewayCredential::SameAsSession),
    );
    let holding = profile(Rdp, |layer| {
        login(layer, OWN);
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::SameAsSession);
    });
    let data = Data::new().with_session(&stored).with_profile(&holding);
    let mut next = stored;
    set_login(&mut next, Some(CredentialChoice::None));
    let bare = edited(&holding, |layer| layer.login.credential = None);

    assert!(data.saving(&next).is_empty());
    assert!(data.saving_profile(&bare).is_empty());
}

#[test]
fn a_server_that_is_no_longer_checked_is_an_addition_and_the_reverse_is_not() {
    let mut tls = session(Ftp, "a.example", Some(OWN));
    let security = |session: &mut Session, to| {
        let crate::model::ProtocolConfig::Ftp(ftp) = &mut session.protocol else {
            panic!("an FTP session");
        };
        ftp.security = Some(to);
    };
    security(&mut tls, FtpSecurity::ExplicitTls);
    set_hop(&mut tls, http_proxy("proxy.example", None));
    let mut plain = tls.clone();
    security(&mut plain, FtpSecurity::Plain);

    assert_eq!(
        seen(&Data::new().with_session(&tls).saving(&plain)),
        [at(OWN, "a.example:21", Unchecked)]
    );
    assert!(Data::new().with_session(&plain).saving(&tls).is_empty());
}

#[test]
fn a_gateway_written_to_a_profile_without_a_login_is_reported_without_an_entry() {
    let bare = profile(Rdp, |_| {});
    let through = edited(&bare, |layer| {
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::SameAsSession);
    });
    let expected = [(None, Some("gw.example:443".to_owned()), Checked)];

    assert_eq!(seen(&Data::new().saving_profile(&through)), expected);
    let data = Data::new().with_default(&bare);
    assert_eq!(seen(&data.saving_profile(&through)), expected);
    let stored = Data::new().with_profile(&through);
    assert!(stored.saving_profile(&through).is_empty(), "as stored");

    // A gateway that asks, or has its own entry, never gets the login.
    let asks = edited(&bare, |layer| {
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::Ask);
    });
    assert!(data.saving_profile(&asks).is_empty());

    let hop = profile(Vnc, |layer| {
        layer.connect_through.connect_through = http_proxy("proxy.example", None);
    });
    assert_eq!(
        seen(&Data::new().saving_profile(&hop)),
        [(None, Some("proxy.example:3128".to_owned()), Unchecked)]
    );
    let checked = profile(Ssh, |layer| {
        layer.connect_through.connect_through = http_proxy("proxy.example", None);
    });
    assert!(Data::new().saving_profile(&checked).is_empty());
}

#[test]
fn a_named_or_tag_picked_profile_with_a_login_is_an_addition() {
    let named = with_login(Ssh, OWN);
    let picked = with_login(Ssh, OTHER).tagged(&["lab"]);
    let stored = session(Ssh, "a.example", None);
    let data = Data::new()
        .with_session(&stored)
        .with_profile(&named)
        .with_profile(&picked)
        .with_tags(TagCredentials::known(vec![tag_entry(INHERITED, &["dc"])]));

    assert_eq!(
        seen(&data.saving(&naming(stored.clone(), &named))),
        [at(OWN, "a.example:22", Checked)]
    );
    assert_eq!(
        seen(&data.saving(&tagged(stored.clone(), &["lab"]))),
        [at(OTHER, "a.example:22", Checked)]
    );
    assert_eq!(
        seen(&data.saving(&tagged(stored, &["dc"]))),
        [at(INHERITED, "a.example:22", Checked)],
        "an entry a tag picks"
    );
}

#[test]
fn a_login_only_inherited_from_the_default_is_never_a_session_addition() {
    for protocol in [Ssh, Rdp, Ftp, Vnc] {
        let default = with_login(protocol, INHERITED);
        let stored = session(protocol, "a.example", None);
        let own = session(protocol, "own.example", Some(OWN));
        let data = Data::new()
            .with_session(&stored)
            .with_session(&own)
            .with_default(&default);

        let mut moved = stored.clone();
        set_host(&mut moved, "elsewhere.example");
        assert!(data.saving(&moved).is_empty(), "{protocol:?}: moved");
        let new = session(protocol, "new.example", None);
        assert!(data.saving(&new).is_empty(), "{protocol:?}: created");
        let mut cleared = own;
        set_login(&mut cleared, None);
        assert!(data.saving(&cleared).is_empty(), "{protocol:?}: cleared");
    }
}

#[test]
fn a_default_gateway_and_proxy_login_is_not_a_session_addition_either() {
    let default = profile(Rdp, |layer| {
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::Use(entry(OTHER)));
        layer.connect_through.connect_through = socks_proxy("proxy.example", Some(INHERITED));
    });
    let data = Data::new().with_default(&default);

    assert!(data.saving(&session(Rdp, "a.example", None)).is_empty());
}

#[test]
fn pointing_a_session_at_a_named_non_default_profile_with_a_login_is_reported() {
    let default = with_login(Ssh, INHERITED);
    let named = with_login(Ssh, OWN);
    let stored = session(Ssh, "a.example", None);
    let data = Data::new()
        .with_session(&stored)
        .with_default(&default)
        .with_profile(&named);

    let expected = [at(OWN, "a.example:22", Checked)];
    assert_eq!(
        seen(&data.saving(&naming(stored.clone(), &named))),
        expected
    );
    let switch = ConnectChange::SessionProfile {
        session: stored.id,
        profile: Some(named.id()),
    };
    assert_eq!(seen(&data.added(ReachChange::Connect(switch))), expected);
}

#[test]
fn naming_the_current_default_profile_counts_as_inheriting_it() {
    let default = with_login(Ftp, INHERITED);
    let stored = session(Ftp, "a.example", None);
    let data = Data::new().with_session(&stored).with_default(&default);

    let mut next = naming(stored, &default);
    set_host(&mut next, "elsewhere.example");
    assert!(data.saving(&next).is_empty());
}

#[test]
fn clearing_a_tag_that_leaves_only_the_default_login_adds_nothing() {
    let default = with_login(Ssh, INHERITED);
    let stored = tagged(session(Ssh, "a.example", None), &["lab"]);
    let data = Data::new()
        .with_session(&stored)
        .with_default(&default)
        .with_tags(TagCredentials::known(vec![tag_entry(OWN, &["lab"])]));

    assert!(data.saving(&tagged(stored, &[])).is_empty());
}

#[test]
fn a_default_change_reports_every_session_it_reaches() {
    let default = with_login(Ftp, INHERITED);
    let first = session(Ftp, "a.example", None);
    let second = session(Ftp, "b.example", None);
    let own = session(Ftp, "c.example", Some(OWN));
    let data = Data::new()
        .with_session(&first)
        .with_session(&second)
        .with_session(&own)
        .with_profile(&default);

    let mut reported = seen(&data.selecting(Ftp, Some(&default)));
    reported.sort_by_key(|(_, place, _)| place.clone());
    assert_eq!(
        reported,
        [
            (Some(INHERITED), None, Unchecked),
            at(INHERITED, "a.example:21", Unchecked),
            at(INHERITED, "b.example:21", Unchecked),
        ]
    );

    let current = Data::new().with_session(&first).with_default(&default);
    assert!(
        current.selecting(Ftp, Some(&default)).is_empty(),
        "the current default"
    );
    assert!(current.selecting(Ftp, None).is_empty(), "no default");
}

#[test]
fn a_default_whose_port_applies_to_a_login_of_the_session_is_reported() {
    let stored = session(Ssh, "a.example", Some(OWN));
    let port = profile(Ssh, |layer| layer.endpoint.port = Some(2222));
    let data = Data::new().with_session(&stored).with_profile(&port);

    let expected = [at(OWN, "a.example:2222", Checked)];
    assert_eq!(seen(&data.selecting(Ssh, Some(&port))), expected);
}

#[test]
fn selecting_a_default_with_a_login_is_an_addition_when_no_session_inherits_it() {
    let default = profile(Rdp, |layer| {
        login(layer, INHERITED);
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::Use(entry(OTHER)));
    });
    let named = naming(session(Rdp, "a.example", None), &default);
    let data = Data::new().with_session(&named).with_profile(&default);

    assert_eq!(
        seen(&data.selecting(Rdp, Some(&default))),
        [
            (Some(INHERITED), None, Checked),
            at(OTHER, "gw.example:443", Checked),
        ]
    );
}

#[test]
fn a_written_gateway_or_proxy_is_reported_for_a_session_a_named_profile_and_the_default_profile() {
    let same = || gateway("gw.example", GatewayCredential::SameAsSession);
    let rdp = with_login(Rdp, INHERITED);
    let ftp = with_login(Ftp, INHERITED);
    let through_gateway = edited(&rdp, |layer| layer.rdp.gateway = same());
    let through_proxy = edited(&ftp, |layer| {
        layer.connect_through.connect_through = http_proxy("proxy.example", None);
    });
    let to_gateway = at(INHERITED, "gw.example:443", Checked);
    let to_proxy = at(INHERITED, "proxy.example:3128", Unchecked);

    // The session writes it over the login of the default profile.
    let mut desktop = session(Rdp, "a.example", None);
    let mut files = session(Ftp, "a.example", None);
    let data = Data::new()
        .with_session(&desktop)
        .with_session(&files)
        .with_default(&rdp)
        .with_default(&ftp);
    set_gateway(&mut desktop, same());
    assert_eq!(
        seen(&data.saving(&desktop)),
        std::slice::from_ref(&to_gateway)
    );
    set_hop(&mut files, http_proxy("proxy.example", None));
    let added = data.saving(&files);
    assert_eq!(seen(&added), [at(INHERITED, "a.example:21", Unchecked)]);
    let hop = added.uses[0]
        .destination
        .as_ref()
        .and_then(|to| to.hop.as_ref());
    assert_eq!(
        hop.map(ToString::to_string),
        Some("proxy.example:3128".to_owned())
    );

    // Later edits of the same sessions carry nothing new.
    let carried = Data::new()
        .with_session(&desktop)
        .with_session(&files)
        .with_default(&rdp)
        .with_default(&ftp);
    for stored in [&desktop, &files] {
        let mut moved = stored.clone();
        set_host(&mut moved, "elsewhere.example");
        assert!(carried.saving(&moved).is_empty());
    }

    // A named profile and the default one, each used by a session.
    for is_default in [false, true] {
        let mut data = Data::new();
        for profile in [&rdp, &ftp] {
            data = if is_default {
                data.with_default(profile)
            } else {
                data.with_profile(profile)
            };
        }
        let user = |protocol, profile: &ProfileLayer| {
            let session = session(protocol, "a.example", None);
            if is_default {
                session
            } else {
                naming(session, profile)
            }
        };
        let data = data
            .with_session(&user(Rdp, &rdp))
            .with_session(&user(Ftp, &ftp));
        assert_eq!(
            seen(&data.saving_profile(&through_gateway)),
            [to_gateway.clone(), to_gateway.clone()],
            "the profile and its session, default {is_default}"
        );
        assert_eq!(
            seen(&data.saving_profile(&through_proxy)),
            [to_proxy.clone(), at(INHERITED, "a.example:21", Unchecked)],
            "default {is_default}"
        );
    }
}

#[test]
fn a_gateway_the_session_set_before_counts_when_it_starts_to_carry_the_default_login() {
    let default = with_login(Rdp, INHERITED);
    let mut stored = session(Rdp, "a.example", None);
    set_login(&mut stored, Some(CredentialChoice::None));
    set_gateway(
        &mut stored,
        gateway("gw.example", GatewayCredential::SameAsSession),
    );
    let data = Data::new().with_session(&stored).with_default(&default);
    let mut next = stored;
    set_login(&mut next, None);

    assert_eq!(
        seen(&data.saving(&next)),
        [at(INHERITED, "gw.example:443", Checked)]
    );
}

#[test]
fn removing_a_tagged_profile_that_uncovers_another_login_is_an_addition() {
    let first = with_login(Ssh, OWN).named("A").tagged(&["lab"]);
    let second = with_login(Ssh, OTHER).named("B").tagged(&["lab"]);
    let default = with_login(Ssh, INHERITED);
    let stored = tagged(session(Ssh, "a.example", None), &["lab"]);
    let removed = |data: &Data, profile: &ProfileLayer, reassign| {
        seen(&data.added(ReachChange::ProfileRemoved {
            profile: profile.id(),
            reassign,
        }))
    };

    let data = Data::new()
        .with_session(&stored)
        .with_profile(&first)
        .with_profile(&second);
    assert_eq!(
        removed(&data, &first, None),
        [at(OTHER, "a.example:22", Checked)]
    );
    let data = Data::new()
        .with_session(&stored)
        .with_profile(&first)
        .with_default(&default);
    assert_eq!(
        removed(&data, &first, None),
        [at(INHERITED, "a.example:22", Checked)],
        "the default login counts outside a session change"
    );

    let named = naming(session(Ssh, "b.example", None), &first);
    let data = Data::new()
        .with_session(&named)
        .with_profile(&first)
        .with_profile(&second);
    assert_eq!(
        removed(&data, &first, Some(second.id())),
        [at(OTHER, "b.example:22", Checked)]
    );
    assert!(removed(&data, &first, None).is_empty());
}

#[test]
fn removing_the_default_profile_clears_the_default() {
    let port = profile(Ssh, |layer| layer.endpoint.port = Some(2222));
    let stored = session(Ssh, "a.example", Some(OWN));
    let data = Data::new().with_session(&stored).with_default(&port);

    let added = data.added(ReachChange::ProfileRemoved {
        profile: port.id(),
        reassign: None,
    });
    assert_eq!(seen(&added), [at(OWN, "a.example:22", Checked)]);
}

#[test]
fn retagging_an_entry_reports_the_logins_its_new_tags_give() {
    let stored = tagged(session(Ssh, "a.example", None), &["lab"]);
    let data = Data::new()
        .with_session(&stored)
        .with_tags(TagCredentials::known(vec![
            tag_entry(OWN, &["lab"]),
            tag_entry(OTHER, &["lab"]),
        ]));

    let cleared = data.added(ReachChange::EntryTags(&tag_entry(OWN, &[])));
    assert_eq!(seen(&cleared), [at(OTHER, "a.example:22", Checked)]);

    let untagged = Data::new().with_session(&stored);
    let given = untagged.added(ReachChange::EntryTags(&tag_entry(OWN, &["lab"])));
    assert_eq!(seen(&given), [at(OWN, "a.example:22", Checked)]);

    let locked = untagged.with_tags(TagCredentials::unknown());
    let unknown = locked.added(ReachChange::EntryTags(&tag_entry(OWN, &["lab"])));
    assert!(unknown.unknown_tags);
}

#[test]
fn retagging_an_entry_leaves_out_a_default_login_unless_the_session_carries_it_elsewhere() {
    let default = with_login(Rdp, INHERITED);
    let plain = tagged(session(Rdp, "a.example", None), &["lab"]);
    let mut carrying = tagged(session(Rdp, "b.example", None), &["lab"]);
    set_gateway(
        &mut carrying,
        gateway("gw.example", GatewayCredential::SameAsSession),
    );
    let cleared = |stored: &Session| {
        Data::new()
            .with_session(stored)
            .with_default(&default)
            .with_tags(TagCredentials::known(vec![tag_entry(OWN, &["lab"])]))
            .added(ReachChange::EntryTags(&tag_entry(OWN, &[])))
    };

    assert!(cleared(&plain).is_empty());
    assert_eq!(
        seen(&cleared(&carrying)),
        [at(INHERITED, "gw.example:443", Checked)]
    );
}

#[test]
fn proxy_gateway_and_socks_logins_are_found_in_sessions_and_profiles() {
    let data = Data::new();
    let mut desktop = session(Rdp, "a.example", None);
    set_gateway(
        &mut desktop,
        gateway("gw.example", GatewayCredential::Use(entry(OWN))),
    );
    set_hop(&mut desktop, http_proxy("proxy.example", Some(OTHER)));
    let mut shell = session(Ssh, "a.example", None);
    set_hop(&mut shell, socks_proxy("proxy.example", Some(OTHER)));
    shell.protocol.ssh_mut().expect("ssh").options.forwards = Some(socks_forward(OWN));
    let expected_desktop = [
        at(OTHER, "proxy.example:3128", Unchecked),
        at(OWN, "gw.example:443", Checked),
    ];
    let expected_shell = [
        at(OTHER, "proxy.example:1080", Unchecked),
        (Some(OWN), None, Checked),
    ];
    assert_eq!(seen(&data.saving(&desktop)), expected_desktop);
    assert_eq!(seen(&data.saving(&shell)), expected_shell);

    let desktop = profile(Rdp, |layer| {
        layer.rdp.gateway = gateway("gw.example", GatewayCredential::Use(entry(OWN)));
        layer.connect_through.connect_through = http_proxy("proxy.example", Some(OTHER));
    });
    let shell = profile(Ssh, |layer| {
        layer.connect_through.connect_through = socks_proxy("proxy.example", Some(OTHER));
        layer.ssh_extras.forwards = Some(socks_forward(OWN));
    });
    assert_eq!(seen(&data.saving_profile(&desktop)), expected_desktop);
    assert_eq!(seen(&data.saving_profile(&shell)), expected_shell);
}

#[test]
fn a_jump_host_change_counts_only_for_plain_ftp_and_vnc() {
    let jump = session(Ssh, "jump.example", None);
    let via = |jump: &Session| Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    for (protocol, counts) in [
        (Ssh, false),
        (Sftp, false),
        (Scp, false),
        (Rdp, false),
        (Telnet, false),
        (Vnc, true),
        (Ftp, true),
    ] {
        let mut stored = session(protocol, "a.example", Some(OWN));
        let data = Data::new().with_session(&jump).with_session(&stored);
        set_hop(&mut stored, via(&jump));
        assert_eq!(
            !data.saving(&stored).is_empty(),
            counts,
            "{protocol:?}: set"
        );

        let data = data.with_session(&stored);
        let mut moved = jump.clone();
        set_host(&mut moved, "elsewhere.example");
        assert_eq!(
            !data.saving(&moved).is_empty(),
            counts,
            "{protocol:?}: the jump host moved"
        );
    }

    let mut tls = session(Ftp, "a.example", Some(OWN));
    let crate::model::ProtocolConfig::Ftp(ftp) = &mut tls.protocol else {
        panic!("an FTP session");
    };
    ftp.security = Some(FtpSecurity::ImplicitTls);
    let data = Data::new().with_session(&jump).with_session(&tls);
    set_hop(&mut tls, via(&jump));
    assert!(data.saving(&tls).is_empty(), "FTPS");
}

#[test]
fn unknown_tags_are_reported_not_ignored() {
    let stored = tagged(session(Ssh, "a.example", None), &["lab"]);
    let data = Data::new()
        .with_session(&stored)
        .with_tags(TagCredentials::unknown());

    let mut moved = stored.clone();
    set_host(&mut moved, "b.example");
    let mut port = stored.clone();
    port.protocol.ssh_mut().expect("ssh").port = Some(2222);
    let mut protocol = tagged(session(Sftp, "a.example", None), &["lab"]);
    protocol.id = stored.id;
    let named = profile(Ssh, |_| {});
    for (what, next) in [
        ("new", tagged(session(Ssh, "a.example", None), &["lab"])),
        ("host", moved.clone()),
        ("port", port),
        ("protocol", protocol),
        ("tags", tagged(stored.clone(), &["lab", "dc"])),
        ("profile", naming(stored.clone(), &named)),
    ] {
        assert!(data.saving(&next).unknown_tags, "{what}");
    }

    let mut own = moved;
    set_login(&mut own, Some(CredentialChoice::None));
    assert!(!data.saving(&own).unknown_tags, "a login of its own");
    let untagged = tagged(stored.clone(), &[]);
    assert!(!data.saving(&untagged).unknown_tags, "no tags");
    let port = profile(Ssh, |layer| layer.endpoint.port = Some(2222));
    let data = data.with_profile(&port);
    assert!(
        data.selecting(Ssh, Some(&port)).unknown_tags,
        "a default that moves the session's port"
    );
    let known = data.with_tags(TagCredentials::none());
    assert!(!known.saving(&own).unknown_tags);
}

#[test]
fn editing_notes_of_a_tagged_session_sets_no_unknown_tags() {
    let mut stored = tagged(session(Vnc, "a.example", None), &["lab"]);
    set_hop(&mut stored, http_proxy("proxy.example", None));
    let data = Data::new()
        .with_session(&stored)
        .with_tags(TagCredentials::unknown());
    let mut next = stored.clone();
    next.name = "renamed".to_owned();
    next.notes = "rack 4".to_owned();
    assert!(data.saving(&next).is_empty());

    set_hop(&mut next, http_proxy("elsewhere.example", None));
    assert!(data.saving(&next).unknown_tags, "the route of VNC");
}

#[test]
fn every_vnc_security_preference_has_its_protection() {
    use VncSecurityPreference as P;

    for security in P::ALL {
        let checked = |plaintext: bool| match security {
            P::Ra2 => Checked,
            P::VeNCrypt if !plaintext => Checked,
            P::Auto | P::None | P::VncAuth | P::VeNCrypt | P::Tight | P::Ard | P::MsLogonIi => {
                Unchecked
            }
        };
        for plaintext in [false, true] {
            let mut next = session(Vnc, "a.example", Some(OWN));
            let crate::model::ProtocolConfig::Vnc(vnc) = &mut next.protocol else {
                panic!("a VNC session");
            };
            vnc.display.security = Some(security);
            vnc.display.allow_plaintext_credentials = Some(plaintext);

            assert_eq!(
                seen(&Data::new().saving(&next)),
                [at(OWN, "a.example:5900", checked(plaintext))],
                "{security:?}, plaintext {plaintext}"
            );
        }
    }
}

#[test]
fn every_protocol_has_its_protection() {
    for protocol in ProfileProtocol::ALL {
        // A new protocol does not compile until it is placed here.
        let expected = match protocol {
            Ssh | Sftp | Scp => vec![at(OWN, "a.example:22", Checked)],
            Rdp => vec![at(OWN, "a.example:3389", Checked)],
            Telnet => vec![at(OWN, "a.example:23", Checked)],
            Serial => vec![(Some(OWN), None, Checked)],
            Ftp => vec![at(OWN, "a.example:21", Unchecked)],
            Vnc => vec![at(OWN, "a.example:5900", Unchecked)],
            LocalShell => Vec::new(),
        };
        let next = session(protocol, "a.example", Some(OWN));

        assert_eq!(seen(&Data::new().saving(&next)), expected, "{protocol:?}");
    }
}

#[test]
fn a_session_with_its_own_cleartext_opt_in_is_found_when_a_write_moves_it() {
    let opt_in = |mut session: Session, on: bool| {
        let crate::model::ProtocolConfig::Ftp(ftp) = &mut session.protocol else {
            panic!("an FTP session");
        };
        ftp.allow_cleartext_credential = Some(on);
        session
    };
    let jump = session(Ssh, "jump.example", None);
    let mut stored = opt_in(session(Ftp, "a.example", Some(OWN)), true);
    let via = Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    set_hop(&mut stored, via);
    let data = Data::new().with_session(&jump).with_session(&stored);
    let moved = |next: &Session| {
        let change = ReachChange::Connect(ConnectChange::Session(next));
        CredentialReach::moved_cleartext(&change, &data.sessions, &data.profiles)
            .map(|session| session.id)
    };

    let mut host = stored.clone();
    set_host(&mut host, "b.example");
    let mut hop = stored.clone();
    set_hop(&mut hop, http_proxy("proxy.example", None));
    let mut jump_moved = jump.clone();
    set_host(&mut jump_moved, "elsewhere.example");
    let mut notes = stored.clone();
    notes.notes = "rack 4".to_owned();
    set_host(&mut notes, "A.example");

    assert_eq!(moved(&host), Some(stored.id));
    assert_eq!(moved(&hop), Some(stored.id));
    assert_eq!(moved(&jump_moved), Some(stored.id), "the route");
    assert_eq!(moved(&notes), None);
    assert_eq!(moved(&opt_in(host, false)), None, "the opt-in goes too");
}

#[test]
fn only_a_change_to_a_waiting_session_or_its_uses_depends_on_the_tags() {
    let depends = |data: &Data, change: ReachChange<'_>| {
        CredentialReach::depends_on_tags(&change, &data.sessions, &data.profiles)
    };
    let saving = |data: &Data, session: &Session| {
        depends(data, ReachChange::Connect(ConnectChange::Session(session)))
    };
    let mut tagged = session(Ssh, "a", None);
    tagged.tags = vec!["lab".to_owned()];
    let own = Session {
        tags: tagged.tags.clone(),
        ..session(Ssh, "a", Some(OWN))
    };
    let data = Data::new().with_session(&tagged).with_session(&own);

    let mut renamed = tagged.clone();
    renamed.name = "renamed".to_owned();
    let mut moved = tagged.clone();
    set_host(&mut moved, "b");
    let mut given = tagged.clone();
    set_login(&mut given, Some(CredentialChoice::Use(entry(INHERITED))));
    let mut own_moved = own.clone();
    set_host(&mut own_moved, "b");
    let mut own_cleared = own.clone();
    set_login(&mut own_cleared, None);

    assert!(!saving(&data, &session(Ssh, "new", None)));
    assert!(!saving(&data, &renamed));
    assert!(!saving(&data, &own_moved));
    assert!(saving(&data, &moved));
    assert!(saving(&data, &given), "the login before is not known");
    assert!(saving(&data, &own_cleared));
}

/// Which of `sessions` and `profiles` saved together count, with every entry but `OTHER` picked.
fn in_batch(
    data: &Data,
    sessions: &[&Session],
    profiles: &[&ProfileLayer],
) -> HashSet<CredentialHolder> {
    let profiles: Vec<ProfileLayer> = profiles.iter().map(|it| (*it).clone()).collect();
    let picked = |id| id != entry(OTHER);
    CredentialReach::in_batch(sessions, &profiles, &data.sessions, &data.profiles, picked)
}

fn holders(sessions: &[&Session], profiles: &[&ProfileLayer]) -> HashSet<CredentialHolder> {
    let sessions = sessions.iter().map(|it| CredentialHolder::Session(it.id));
    let profiles = profiles.iter().map(|it| CredentialHolder::Profile(it.id()));
    sessions.chain(profiles).collect()
}

#[test]
fn a_batch_counts_logins_from_tags_named_profiles_and_the_default() {
    let named = with_login(Ssh, OWN);
    let default = with_login(Rdp, INHERITED);
    let tags = TagCredentials::known(vec![tag_entry(OWN, &["prod"]), tag_entry(OTHER, &["lab"])]);
    let data = Data::new()
        .with_profile(&named)
        .with_default(&default)
        .with_tags(tags);
    let by_tag = tagged(session(Ssh, "a.example", None), &["prod"]);
    let by_profile = naming(session(Ssh, "a.example", None), &named);
    let by_default = session(Rdp, "a.example", None);
    let none = session(Ssh, "a.example", None);
    let not_picked = tagged(session(Ssh, "a.example", None), &["lab"]);
    let own = session(Ssh, "a.example", Some(OTHER));

    let all = [&by_tag, &by_profile, &by_default, &none, &not_picked, &own];
    assert_eq!(
        in_batch(&data, &all, &[]),
        holders(&[&by_tag, &by_profile, &by_default], &[])
    );

    let brought = with_login(Ssh, OWN);
    let uses_it = naming(session(Ssh, "a.example", None), &brought);
    assert_eq!(
        in_batch(&data, &[&uses_it], &[&brought]),
        holders(&[&uses_it], &[&brought]),
        "a profile of the same batch"
    );
}

#[test]
fn a_batch_counts_sessions_whose_tags_are_not_known_yet() {
    let data = Data::new().with_tags(TagCredentials::unknown());
    let waiting = tagged(session(Ssh, "a.example", None), &["prod"]);
    let own = tagged(session(Ssh, "a.example", Some(OTHER)), &["prod"]);
    let untagged = session(Ssh, "a.example", None);
    let shell = tagged(blank(LocalShell), &["prod"]);

    assert_eq!(
        in_batch(&data, &[&waiting, &own, &untagged, &shell], &[]),
        holders(&[&waiting], &[])
    );
}

#[test]
fn a_batch_counts_what_sends_the_login_of_another_session_elsewhere() {
    let jump = session(Ssh, "jump.example", None);
    let mut via = session(Ftp, "a.example", Some(OWN));
    set_hop(&mut via, Some(ProxyChoice::Via(ProxyRef::Session(jump.id))));
    let prod = tagged(session(Vnc, "b.example", Some(OWN)), &["prod"]);
    let data = Data::new()
        .with_session(&jump)
        .with_session(&via)
        .with_session(&prod);
    let mut moved = jump.clone();
    set_host(&mut moved, "elsewhere.example");
    let route = profile(Vnc, |layer| {
        layer.connect_through.connect_through = http_proxy("proxy.example", None);
    });
    let tagged_route = route.clone().tagged(&["prod"]);

    assert_eq!(in_batch(&data, &[&moved], &[]), holders(&[&moved], &[]));
    assert_eq!(
        in_batch(&data, &[], &[&tagged_route]),
        holders(&[], &[&tagged_route])
    );
    assert!(in_batch(&data, &[&jump], &[&route]).is_empty());
}

#[test]
fn a_batch_counts_sessions_a_newer_file_decides() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = dir.path().join("profiles").join("protocol");
    std::fs::create_dir_all(&folder).expect("folder");
    std::fs::write(folder.join("defaults.toml"), "schema_version = 2\n").expect("defaults");
    let data = Data {
        sessions: SessionSnapshot::default(),
        profiles: ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default()),
    };
    let plain = session(Ssh, "a.example", None);
    let shell = blank(LocalShell);

    assert_eq!(
        in_batch(&data, &[&plain, &shell], &[]),
        holders(&[&plain], &[])
    );
}
