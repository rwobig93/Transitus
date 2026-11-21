use transitus_core::logging::Secret;

use super::*;

fn dynamic_spec(bind_addr: &str, auth: bool, open: bool) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: bind_addr.into(),
        bind_port: 1080,
        allow_non_loopback_bind: open,
        socks_auth_required: auth,
        credential: None,
    }
}

#[test]
fn a_local_spec_converts_with_its_endpoints_and_opt_in() {
    let spec = PortForwardSpec::Local {
        bind_addr: "0.0.0.0".into(),
        bind_port: 8080,
        remote_host: "db".into(),
        remote_port: 5432,
        allow_non_loopback_bind: true,
    };
    let forward = PortForward::try_from(&spec).unwrap();
    assert_eq!(
        forward.kind,
        ForwardKind::Local {
            bind_addr: Ipv4Addr::UNSPECIFIED.into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
        }
    );
    assert!(forward.options.allow_non_loopback_bind);
    // The opt-in does not bypass policy: a loopback-only policy still refuses it.
    assert!(matches!(
        forward.check(&ForwardPolicy::LOOPBACK_ONLY),
        Err(ForwardError::NonLoopbackDenied(_))
    ));

    let closed = PortForwardSpec::Local {
        bind_addr: "0.0.0.0".into(),
        bind_port: 8080,
        remote_host: "db".into(),
        remote_port: 5432,
        allow_non_loopback_bind: false,
    };
    let forward = PortForward::try_from(&closed).unwrap();
    assert!(!forward.options.allow_non_loopback_bind);
    assert!(matches!(
        forward.check(&ForwardPolicy::default()),
        Err(ForwardError::NonLoopbackNotConfirmed(_))
    ));
}

#[test]
fn a_remote_spec_converts_with_its_endpoints() {
    let spec = PortForwardSpec::Remote {
        remote_bind_addr: String::new(),
        remote_bind_port: 9000,
        local_host: "web".into(),
        local_port: 80,
        allow_non_loopback_bind: true,
    };
    let forward = PortForward::try_from(&spec).unwrap();
    assert_eq!(
        forward.kind,
        ForwardKind::Remote {
            remote_bind_addr: String::new(),
            remote_bind_port: 9000,
            local_host: "web".into(),
            local_port: 80,
        }
    );
    assert!(forward.options.allow_non_loopback_bind);
}

#[test]
fn a_dynamic_spec_converts_and_never_starts_unauthenticated_when_auth_is_required() {
    let open = PortForward::try_from(&dynamic_spec("::1", false, false)).unwrap();
    assert_eq!(
        open.kind,
        ForwardKind::Dynamic {
            bind_addr: "::1".parse().unwrap(),
            bind_port: 1080,
        }
    );
    assert!(matches!(open.options.socks_auth, SocksAuth::None));

    let required = dynamic_spec("127.0.0.1", true, false);
    assert!(matches!(
        PortForward::try_from(&required),
        Err(ForwardError::Invalid(_))
    ));
    let credentials = Arc::new(SocksCredentials::new("bob", Secret::new("pw".into())).unwrap());
    let forward = PortForward::from_spec(&required, Some(credentials)).unwrap();
    assert!(matches!(
        forward.options.socks_auth,
        SocksAuth::UsernamePassword(_)
    ));
}

#[test]
fn an_invalid_spec_does_not_convert() {
    for spec in [
        dynamic_spec("not-an-ip", false, false),
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: 0,
            remote_host: "db".into(),
            remote_port: 0,
            allow_non_loopback_bind: false,
        },
    ] {
        assert!(matches!(
            PortForward::try_from(&spec),
            Err(ForwardError::Invalid(_))
        ));
    }
}

#[test]
fn loopback_binds_need_no_opt_in() {
    let policy = ForwardPolicy::default();
    for kind in [
        ForwardKind::local(0, "db", 5432),
        ForwardKind::dynamic(0),
        ForwardKind::remote(0, "127.0.0.1", 80),
    ] {
        assert_eq!(PortForward::new(kind).check(&policy).unwrap(), None);
    }
    let v6 = ForwardKind::Dynamic {
        bind_addr: "::1".parse().unwrap(),
        bind_port: 0,
    };
    assert_eq!(PortForward::new(v6).check(&policy).unwrap(), None);
}

#[test]
fn non_loopback_binds_need_opt_in_and_policy() {
    let wildcard = ForwardKind::Local {
        bind_addr: Ipv4Addr::UNSPECIFIED.into(),
        bind_port: 8080,
        remote_host: "db".into(),
        remote_port: 5432,
    };
    let plain = PortForward::new(wildcard.clone());
    assert!(matches!(
        plain.check(&ForwardPolicy::default()),
        Err(ForwardError::NonLoopbackNotConfirmed(_))
    ));
    let opted_in = PortForward::new(wildcard).allow_non_loopback_bind();
    assert_eq!(
        opted_in
            .check(&ForwardPolicy::default())
            .unwrap()
            .as_deref(),
        Some("0.0.0.0:8080")
    );
    assert!(matches!(
        opted_in.check(&ForwardPolicy::LOOPBACK_ONLY),
        Err(ForwardError::NonLoopbackDenied(_))
    ));
    assert!(matches!(
        opted_in.check(&ForwardPolicy::DISABLED),
        Err(ForwardError::Disabled)
    ));
}

#[test]
fn remote_bind_addresses_are_classified() {
    for (addr, loopback) in [
        ("localhost", true),
        ("LOCALHOST", true),
        ("127.0.0.1", true),
        ("::1", true),
        ("", false),
        ("0.0.0.0", false),
        ("192.168.1.5", false),
        ("example.com", false),
    ] {
        let kind = ForwardKind::Remote {
            remote_bind_addr: addr.into(),
            remote_bind_port: 2222,
            local_host: "h".into(),
            local_port: 1,
        };
        assert_eq!(kind.exposure().is_none(), loopback, "{addr:?}");
    }
}

#[test]
fn invalid_specs_are_rejected() {
    let policy = ForwardPolicy::default();
    for kind in [
        ForwardKind::local(0, "", 80),
        ForwardKind::local(0, "a b", 80),
        ForwardKind::local(0, "host", 0),
        ForwardKind::remote(0, "localhost", 0),
        ForwardKind::remote(0, "bad\nhost", 80),
        ForwardKind::Remote {
            remote_bind_addr: "x\0".into(),
            remote_bind_port: 1,
            local_host: "h".into(),
            local_port: 1,
        },
    ] {
        assert!(
            matches!(
                PortForward::new(kind.clone()).check(&policy),
                Err(ForwardError::Invalid(_))
            ),
            "{kind}"
        );
    }
}

#[test]
fn forwarded_channels_match_only_requested_forwards() {
    assert!(address_matches("localhost", "localhost"));
    assert!(address_matches("localhost", "127.0.0.1"));
    assert!(address_matches("localhost", "::1"));
    assert!(!address_matches("localhost", "10.0.0.1"));
    assert!(address_matches("10.0.0.1", "10.0.0.1"));
    assert!(!address_matches("10.0.0.1", "10.0.0.2"));
    assert!(!address_matches("127.0.0.1", "localhost"));
    assert!(address_matches("", "203.0.113.9"));
    assert!(address_matches("0.0.0.0", "203.0.113.9"));

    let (sink, _incoming) = mpsc::channel(1);
    let mut route = Route {
        id: ForwardId(1),
        address: "localhost".into(),
        port: Some(2222),
        sink,
    };
    assert!(route.matches("localhost", 2222));
    assert!(!route.matches("localhost", 2223));
    route.port = None;
    assert!(route.matches("127.0.0.1", 40000));
}

#[test]
fn router_rejects_everything_without_a_forward_or_handler() {
    let router = ForwardRouter::new(None, ResourceProbe::new());
    for kind in [
        InboundChannelKind::ForwardedTcpip {
            connected_address: "localhost".into(),
            connected_port: 22,
            originator_address: "1.2.3.4".into(),
            originator_port: 5,
        },
        InboundChannelKind::ForwardedStreamlocal {
            socket_path: "/tmp/s".into(),
        },
        InboundChannelKind::X11 {
            originator_address: "1.2.3.4".into(),
            originator_port: 5,
        },
    ] {
        assert!(!router.should_accept(&kind), "{kind:?}");
    }
}

#[test]
fn display_uses_ssh_option_notation() {
    assert_eq!(
        ForwardKind::local(8080, "db", 5432).to_string(),
        "-L 127.0.0.1:8080:db:5432"
    );
    assert_eq!(ForwardKind::dynamic(1080).to_string(), "-D 127.0.0.1:1080");
    assert_eq!(
        ForwardKind::remote(2222, "127.0.0.1", 22).to_string(),
        "-R localhost:2222:127.0.0.1:22"
    );
}
