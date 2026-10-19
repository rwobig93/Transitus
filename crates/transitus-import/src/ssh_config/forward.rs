use transitus_core::model::PortForwardSpec;

/// Turns the arguments of a `LocalForward`, `RemoteForward` or `DynamicForward` line into a
/// stored forward. A forward that listens beyond loopback is refused: opting in to that is a
/// decision the person importing makes in the session editor, never a file's.
pub(super) struct ForwardParser;

#[derive(Clone, Copy)]
pub(super) enum ForwardKind {
    Local,
    Remote,
    Dynamic,
}

/// One side of a forward: an optional host and a port.
struct Endpoint<'a> {
    host: Option<&'a str>,
    port: u16,
}

impl ForwardParser {
    /// `Err` holds a static reason for the report; the offending text is never quoted.
    pub(super) fn parse(
        kind: ForwardKind,
        args: &[String],
    ) -> Result<PortForwardSpec, &'static str> {
        let spec = match (kind, args) {
            (ForwardKind::Dynamic, [listen]) => {
                let listen = Endpoint::parse(listen, false)?;
                PortForwardSpec::Dynamic {
                    bind_addr: Self::local_bind(listen.host),
                    bind_port: Self::listen_port(&listen)?,
                    allow_non_loopback_bind: false,
                    socks_auth_required: false,
                    credential: None,
                }
            }
            (ForwardKind::Local, [listen, target]) => {
                let (listen, target) = (
                    Endpoint::parse(listen, false)?,
                    Endpoint::parse(target, true)?,
                );
                PortForwardSpec::Local {
                    bind_addr: Self::local_bind(listen.host),
                    bind_port: Self::listen_port(&listen)?,
                    remote_host: target.host.ok_or("has no destination host")?.to_owned(),
                    remote_port: target.port,
                    allow_non_loopback_bind: false,
                }
            }
            (ForwardKind::Remote, [listen, target]) => {
                let (listen, target) = (
                    Endpoint::parse(listen, false)?,
                    Endpoint::parse(target, true)?,
                );
                PortForwardSpec::Remote {
                    remote_bind_addr: listen.host.unwrap_or("localhost").to_owned(),
                    remote_bind_port: listen.port,
                    local_host: target.host.ok_or("has no destination host")?.to_owned(),
                    local_port: target.port,
                    allow_non_loopback_bind: false,
                }
            }
            _ => return Err("is not in a form Transitus can store"),
        };
        spec.validate().map_err(|_| "is not valid")?;
        if spec.is_exposed() {
            return Err("listens beyond loopback");
        }
        Ok(spec)
    }

    /// `localhost` is the loopback address; any other name is not an address.
    fn local_bind(host: Option<&str>) -> String {
        match host {
            Some(host) if !host.eq_ignore_ascii_case("localhost") => host.to_owned(),
            _ => "127.0.0.1".to_owned(),
        }
    }

    /// A local listener on port 0 would pick a port nobody can write down.
    fn listen_port(listen: &Endpoint<'_>) -> Result<u16, &'static str> {
        if listen.port == 0 {
            return Err("is not valid");
        }
        Ok(listen.port)
    }
}

impl<'a> Endpoint<'a> {
    /// `[host:]port` with `host` optionally in `[]` (IPv6). A destination must name a host;
    /// the caller decides whether port 0 is allowed.
    fn parse(text: &'a str, destination: bool) -> Result<Self, &'static str> {
        if text.contains(['/', '%', '$']) {
            return Err("is not in a form Transitus can store");
        }
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, port) = rest.split_once("]:").ok_or("is not valid")?;
            (Some(host), port)
        } else {
            match text.rsplit_once(':') {
                Some((host, _)) if host.contains(':') => return Err("is not valid"),
                Some((host, port)) => (Some(host), port),
                None => (None, text),
            }
        };
        if destination && host.is_none() {
            return Err("has no destination host");
        }
        let port = Some(port)
            .filter(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|port| port.parse::<u16>().ok())
            .ok_or("is not valid")?;
        Ok(Self { host, port })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(kind: ForwardKind, args: &[&str]) -> Result<PortForwardSpec, &'static str> {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        ForwardParser::parse(kind, &args)
    }

    #[test]
    fn a_local_forward_binds_loopback_unless_told_otherwise() {
        assert_eq!(
            parse(ForwardKind::Local, &["8080", "db.internal:80"]),
            Ok(PortForwardSpec::Local {
                bind_addr: "127.0.0.1".into(),
                bind_port: 8080,
                remote_host: "db.internal".into(),
                remote_port: 80,
                allow_non_loopback_bind: false,
            })
        );
        let named = parse(ForwardKind::Local, &["localhost:8080", "[::1]:80"]).unwrap();
        assert_eq!(named.local_bind(), Some([127, 0, 0, 1].into()));
        assert!(matches!(
            named,
            PortForwardSpec::Local { ref remote_host, .. } if remote_host == "::1"
        ));
        assert!(parse(ForwardKind::Local, &["[::1]:8080", "h:1"]).is_ok());
    }

    #[test]
    fn forwards_that_listen_beyond_loopback_are_refused() {
        for listen in [
            "*:8080",
            "0.0.0.0:8080",
            ":8080",
            "192.168.1.5:8080",
            "lan.example:8080",
        ] {
            assert!(
                parse(ForwardKind::Local, &[listen, "h:1"]).is_err(),
                "{listen}"
            );
            assert!(parse(ForwardKind::Dynamic, &[listen]).is_err(), "{listen}");
        }
        for listen in ["*:8080", "0.0.0.0:8080", ":8080", "10.0.0.1:8080"] {
            assert!(
                parse(ForwardKind::Remote, &[listen, "h:1"]).is_err(),
                "{listen}"
            );
        }
    }

    #[test]
    fn a_remote_forward_listens_on_the_server_loopback_by_default() {
        assert_eq!(
            parse(ForwardKind::Remote, &["9000", "localhost:9000"]),
            Ok(PortForwardSpec::Remote {
                remote_bind_addr: "localhost".into(),
                remote_bind_port: 9000,
                local_host: "localhost".into(),
                local_port: 9000,
                allow_non_loopback_bind: false,
            })
        );
        assert!(
            parse(ForwardKind::Remote, &["localhost:0", "h:1"]).is_ok(),
            "port 0 is the server's choice"
        );
        assert!(
            parse(ForwardKind::Remote, &["9000"]).is_err(),
            "a remote SOCKS forward"
        );
    }

    #[test]
    fn a_dynamic_forward_is_a_loopback_socks_proxy() {
        assert_eq!(
            parse(ForwardKind::Dynamic, &["1080"]),
            Ok(PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            })
        );
    }

    #[test]
    fn malformed_forwards_are_refused() {
        assert!(parse(ForwardKind::Local, &["8080"]).is_err());
        assert!(
            parse(ForwardKind::Local, &["8080", "db"]).is_err(),
            "no destination port"
        );
        assert!(
            parse(ForwardKind::Local, &["8080", "80"]).is_err(),
            "no destination host"
        );
        assert!(parse(ForwardKind::Local, &["0", "h:1"]).is_err());
        assert!(parse(ForwardKind::Local, &["8080", "h:0"]).is_err());
        assert!(parse(ForwardKind::Local, &["8080", "h:70000"]).is_err());
        assert!(parse(ForwardKind::Local, &["8080", "h:+1"]).is_err());
        assert!(
            parse(ForwardKind::Local, &["/tmp/sock", "h:1"]).is_err(),
            "unix socket"
        );
        assert!(
            parse(ForwardKind::Local, &["8080", "%h:80"]).is_err(),
            "token"
        );
        assert!(parse(ForwardKind::Local, &["8080", "a:b:80"]).is_err());
        assert!(
            parse(
                ForwardKind::Local,
                &["8080", &format!("{}:1", "h".repeat(256))]
            )
            .is_err()
        );
        assert!(parse(ForwardKind::Dynamic, &["1080", "extra"]).is_err());
        assert!(parse(ForwardKind::Dynamic, &[]).is_err());
    }
}
