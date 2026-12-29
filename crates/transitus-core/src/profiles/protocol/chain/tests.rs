use tempfile::TempDir;

use super::*;
use crate::model::{RdpProtocolProfile, SshProtocolProfile, TabTitle, TabTitleMode};
use crate::profiles::protocol::PolicyBaseline;
use crate::profiles::protocol::resolve::tests::blank;

use ProfileProtocol::{Rdp, Ssh};

mod snapshot_cache;

struct Data {
    _dir: TempDir,
    sessions: TypedStore<Session>,
}

impl Data {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        Self {
            sessions: TypedStore::open(dir.path(), 1).expect("open sessions"),
            _dir: dir,
        }
    }

    fn save(&self, session: &Session) {
        self.sessions.save(session).expect("save session");
    }
}

fn session(name: &str, protocol: ProfileProtocol, proxy: Option<ProxyChoice>) -> Session {
    let mut session = blank(protocol);
    session.name = name.into();
    if let Some(unit) = session.protocol.proxy_mut() {
        *unit = proxy;
    }
    session
}

fn via(target: &Session) -> Option<ProxyChoice> {
    Some(ProxyChoice::Via(ProxyRef::Session(target.id)))
}

fn set() -> ProtocolProfileSet {
    ProtocolProfileSet::new(&PolicyBaseline::default())
}

fn names(path: &[ChainStep]) -> Vec<&str> {
    path.iter().map(|step| step.name.as_str()).collect()
}

#[test]
fn a_session_inheriting_a_jump_to_itself_is_refused_and_named() {
    let data = Data::new();
    let jump = session("S", Ssh, None);
    data.save(&jump);
    data.save(&session("A", Ssh, None));
    let mut profiles = set();
    let mut profile = SshProtocolProfile::empty("Jump".into());
    profiles.insert(ProfileLayer::from(&profile));
    profiles.set_default(Ssh, Some(profile.id));
    profile.connect_through.connect_through = via(&jump);

    let refused = check_connect_through(
        &profiles,
        &data.sessions,
        ConnectChange::Profile(&ProfileLayer::from(&profile)),
    )
    .expect_err("a loop");

    let ConnectLoop::Cycle { path, self_loop } = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(*self_loop, Some(jump.id));
    assert!(names(path).ends_with(&["S", "S"]), "{path:?}");
    assert!(refused.to_string().ends_with("S -> S"), "{refused}");

    // In memory: until sessions move to schema 2 a stored "direct" reads back as unset.
    let mut direct = jump.clone();
    direct.protocol.ssh_mut().expect("ssh").proxy = Some(ProxyChoice::Direct);
    let sessions: HashMap<_, _> = [direct, session("A", Ssh, None)]
        .into_iter()
        .map(|session| (session.id, session))
        .collect();
    assert_eq!(
        check_sessions(
            &profiles,
            &sessions,
            ConnectChange::Profile(&ProfileLayer::from(&profile)),
        ),
        Ok(())
    );
}

#[test]
fn a_default_change_or_a_profile_switch_that_makes_a_self_loop_is_refused() {
    let data = Data::new();
    let jump = session("S", Ssh, None);
    data.save(&jump);
    let mut profiles = set();
    let mut profile = SshProtocolProfile::empty("Jump".into());
    profile.connect_through.connect_through = via(&jump);
    profiles.insert(ProfileLayer::from(&profile));

    let changes = [
        ConnectChange::Default {
            protocol: Ssh,
            profile: Some(profile.id),
        },
        ConnectChange::SessionProfile {
            session: jump.id,
            profile: Some(profile.id),
        },
    ];
    for change in changes {
        let refused = check_connect_through(&profiles, &data.sessions, change.clone());
        assert_eq!(
            refused,
            Err(ConnectLoop::Cycle {
                path: vec![
                    ChainStep {
                        id: jump.id,
                        name: "S".into()
                    };
                    2
                ],
                self_loop: Some(jump.id),
            }),
            "{change:?}"
        );
    }
    let removal = ConnectChange::Default {
        protocol: Ssh,
        profile: None,
    };
    assert_eq!(
        check_connect_through(&profiles, &data.sessions, removal),
        Ok(())
    );
}

#[test]
fn a_session_save_that_closes_a_loop_is_refused() {
    let data = Data::new();
    let mut b = session("B", Ssh, None);
    let a = session("A", Ssh, via(&b));
    data.save(&a);
    data.save(&b);
    b.protocol.ssh_mut().expect("ssh").proxy = via(&a);

    let refused = check_connect_through(&set(), &data.sessions, ConnectChange::Session(&b));

    let Err(ConnectLoop::Cycle { path, self_loop }) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(names(&path), ["B", "A", "B"]);
    assert_eq!(self_loop, None);
}

#[test]
fn an_old_loop_the_change_does_not_touch_is_not_blamed() {
    let data = Data::new();
    let mut x = session("X", Ssh, None);
    let y = session("Y", Ssh, via(&x));
    x.protocol.ssh_mut().expect("ssh").proxy = via(&y);
    data.save(&x);
    data.save(&y);
    let mut profiles = set();
    let mut profile = SshProtocolProfile::empty("Titles".into());
    profiles.insert(ProfileLayer::from(&profile));
    profiles.set_default(Ssh, Some(profile.id));
    profile.tab_title.tab_title = TabTitle {
        mode: TabTitleMode::Name,
        template: String::new(),
    };

    let titles = ConnectChange::Profile(&ProfileLayer::from(&profile));
    assert_eq!(
        check_connect_through(&profiles, &data.sessions, titles),
        Ok(())
    );
    let into_the_loop = session("Z", Ssh, via(&x));
    assert_eq!(
        check_connect_through(
            &profiles,
            &data.sessions,
            ConnectChange::Session(&into_the_loop)
        ),
        Ok(())
    );
}

#[test]
fn a_chain_of_more_than_sixteen_jump_hosts_is_refused() {
    let data = Data::new();
    let mut chain: Vec<Session> = (0..18)
        .map(|n| session(&format!("s{n}"), Ssh, None))
        .collect();
    for n in 0..15 {
        let next = via(&chain[n + 1]);
        chain[n].protocol.ssh_mut().expect("ssh").proxy = next;
    }
    for session in &chain {
        data.save(session);
    }

    // s0 -> s16 is sixteen jump hosts.
    chain[15].protocol.ssh_mut().expect("ssh").proxy = via(&chain[16]);
    assert_eq!(
        check_connect_through(&set(), &data.sessions, ConnectChange::Session(&chain[15])),
        Ok(())
    );
    data.save(&chain[15]);

    chain[16].protocol.ssh_mut().expect("ssh").proxy = via(&chain[17]);
    let refused = check_connect_through(&set(), &data.sessions, ConnectChange::Session(&chain[16]));

    let Err(ConnectLoop::TooManyHops { path, limit }) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(limit, MAX_CHAIN_HOPS);
    assert_eq!(names(&path).first(), Some(&"s0"));
    assert_eq!(path.len(), 18);
}

#[test]
fn a_profile_of_another_protocol_does_not_make_a_loop() {
    let data = Data::new();
    let jump = session("S", Ssh, None);
    data.save(&jump);
    data.save(&session("R", Rdp, None));
    let mut profiles = set();
    let mut rdp = RdpProtocolProfile::empty("Through S".into());
    rdp.connect_through.connect_through = via(&jump);
    profiles.insert(ProfileLayer::from(&rdp));

    let changes = [
        ConnectChange::Default {
            protocol: Rdp,
            profile: Some(rdp.id),
        },
        ConnectChange::SessionProfile {
            session: jump.id,
            profile: Some(rdp.id),
        },
    ];
    for change in changes {
        assert_eq!(
            check_connect_through(&profiles, &data.sessions, change.clone()),
            Ok(()),
            "{change:?}"
        );
    }
}

#[test]
fn a_snapshot_is_read_once_and_sees_the_writes_recorded_in_it() {
    let data = Data::new();
    let mut a = session("A", Ssh, None);
    let mut b = session("B", Ssh, None);
    data.save(&a);
    data.save(&b);
    let mut snapshot = SessionSnapshot::read(&data.sessions);

    a.protocol.ssh_mut().expect("ssh").proxy = via(&b);
    assert_eq!(
        check_connect_through_in(&set(), &snapshot, ConnectChange::Session(&a)),
        Ok(())
    );
    snapshot.record(&a);
    b.protocol.ssh_mut().expect("ssh").proxy = via(&a);

    let refused = check_connect_through_in(&set(), &snapshot, ConnectChange::Session(&b));
    let Err(ConnectLoop::Cycle { path, .. }) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(names(&path), ["B", "A", "B"]);
    assert_eq!(
        check_connect_through(&set(), &data.sessions, ConnectChange::Session(&b)),
        Ok(()),
        "the store was not written, only the snapshot knows of A"
    );
}
