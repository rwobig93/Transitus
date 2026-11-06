//! Kerberos `gssapi-with-mic` (RFC 4462) authentication: a [`KerberosBackend`] for the SSH client
//! auth registry (`AuthRegistry::register_gssapi`).
//!
//! # Design
//!
//! - The portable core here owns everything RFC 4462 specific: the Kerberos 5 mechanism OID,
//!   the `service/host` SPN, mechanism verification, the token exchange and the MIC over the
//!   session-bound data russh hands to `step`. It runs on top of two small platform traits,
//!   [`GssPlatform`] (open a client context for a target) and [`SecContext`] (advance the
//!   context, compute a MIC), so the whole state machine is unit-tested with mocks.
//! - Platform backends never touch ticket bytes: they acquire a credential handle for the
//!   *current user* from the OS cache and let the OS produce every token.
//!   - Windows ([`SystemPlatform`] = SSPI, `gssapi/sspi.rs`): `AcquireCredentialsHandleW`
//!     (`Kerberos` package, outbound), `InitializeSecurityContextW` and `MakeSignature`
//!     through the `windows` bindings (LSA ticket cache).
//!   - Unix except Apple (`gssapi/system_gss.rs`): the system GSSAPI library (MIT krb5
//!     `libgssapi_krb5.so.2` or Heimdal `libgssapi.so.3`) loaded at run time with `dlopen`
//!     (krb5 ccache). Nothing links against it, so builds need no Kerberos headers or
//!     libclang and hosts without the library simply get "method not applicable".
//!
//! # Why not `sspi`, `libgssapi` or `cross-krb5`
//!
//! - `sspi` 0.22 (Devolutions) is a pure-Rust re-implementation of SSPI. Its Kerberos client
//!   performs its own AS/TGS exchanges from explicit credentials and never reads the LSA
//!   ticket cache, so it cannot do single sign-on and would mean handling raw credentials.
//! - `cross-krb5` 0.5 offers wrap/unwrap only: no `gss_get_mic`/`MakeSignature` (RFC 4462
//!   needs a MIC) and no control over the delegation flag.
//! - `libgssapi` 0.11 needs libclang (`bindgen`), `pkg-config` and the krb5 headers at build
//!   time and links `libgssapi_krb5` into the binary, so the app would not start on hosts
//!   without it. The run-time loader keeps the same functionality without either cost.
//!
//! # Applicability
//!
//! [`GssapiBackend::start`] acquires the credential handle and performs the first
//! `init_sec_context` (which is where the service ticket is requested from the KDC) *before*
//! any SSH message is sent. Any failure there - no ticket, expired TGT, unknown principal, KDC
//! unreachable, library missing, IP-literal host - yields `Ok(None)`, so the method is "not
//! applicable" and the auth chain carries on. Only failures after the server has been
//! engaged (a rejected server token, a failing MIC) are errors.
//!
//! # SPN
//!
//! The service principal is `host/<fqdn>` where `<fqdn>` is the host name as dialled,
//! lower-cased and without a trailing dot (OpenSSH's `GSSAPITrustDns no` behaviour: the name
//! is never canonicalised through DNS). Configure [`KerberosConfig::service_class`] for
//! servers registered under another class. Hosts reached by IP address have no usable SPN
//! and are not applicable; connect by name. Where the DNS name differs from the name in the
//! server's keytab (CNAMEs, load balancers) the service ticket request fails and the method
//! falls through - dial the canonical name.
//!
//! # Delegation
//!
//! Forwardable credential delegation (`GSS_C_DELEG_FLAG` / `ISC_REQ_DELEGATE`) is requested
//! only when [`KerberosConfig::delegate_credentials`] is set (session/policy config, default
//! off); a server request never enables it. Mutual authentication and integrity are always
//! requested (RFC 4462 section 3.4). Windows SSPI and MIT/Heimdal GSSAPI differ in delegation
//! (Win32-OpenSSH#1606), so treat it as per-platform and verify it against the target domain;
//! `docs/admin/kerberos.md` holds the manual AD checklist.

use std::net::IpAddr;
use std::sync::Arc;

use crate::BoxFuture;
use crate::auth::{AuthError, GssapiBackend, GssapiContext, GssapiStep, GssapiTarget};

#[cfg(windows)]
mod sspi;
#[cfg(all(unix, not(target_vendor = "apple")))]
mod system_gss;

/// DER encoding (tag `0x06`, length, contents) of the Kerberos 5 mechanism OID
/// `1.2.840.113554.1.2.2`, as offered in the `gssapi-with-mic` request.
pub const KERBEROS_V5_OID: [u8; 11] = [
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// Failure inside a platform GSSAPI/SSPI call. Carries a human message only (status codes
/// rendered by the OS), never token or ticket bytes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct GssError(pub String);

impl GssError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Backend settings, taken from the session/policy configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KerberosConfig {
    /// Request forwardable-credential delegation. Off by default; opt-in only.
    pub delegate_credentials: bool,
    /// SPN service class. `host` matches OpenSSH servers on both MIT and AD.
    pub service_class: String,
}

impl Default for KerberosConfig {
    fn default() -> Self {
        Self {
            delegate_credentials: false,
            service_class: "host".into(),
        }
    }
}

/// What a platform is asked to open: a client context towards `<service_class>/<host>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextRequest {
    pub service_class: String,
    /// Lower-case host name without a trailing dot.
    pub host: String,
    /// Whether `GSS_C_DELEG_FLAG` / `ISC_REQ_DELEGATE` is requested. Mutual authentication
    /// and integrity are always requested by the platform.
    pub delegate: bool,
}

impl ContextRequest {
    /// Builds the request for `host`, or `None` when the host has no usable SPN (empty, or
    /// an IP literal).
    pub fn new(config: &KerberosConfig, host: &str) -> Option<Self> {
        let trimmed = host.trim().trim_matches(['[', ']']);
        let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() {
            return None;
        }
        Some(Self {
            service_class: config.service_class.clone(),
            host,
            delegate: config.delegate_credentials,
        })
    }

    /// The Kerberos-style SPN, `host/<fqdn>` (Windows target name).
    pub fn spn(&self) -> String {
        format!("{}/{}", self.service_class, self.host)
    }

    /// The GSSAPI host-based service name, `host@<fqdn>` (maps to `host/<fqdn>@REALM`).
    pub fn hostbased_name(&self) -> String {
        format!("{}@{}", self.service_class, self.host)
    }
}

/// One step's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecStep {
    /// Token to send to the server, if the mechanism produced one.
    pub token: Option<Vec<u8>>,
    /// The context is fully established (mutual authentication done).
    pub established: bool,
}

/// A platform security context (blocking calls; the backend runs them on the blocking pool).
pub trait SecContext: Send {
    /// `init_sec_context`: `input` is the server's token (`None` on the first call).
    fn step(&mut self, input: Option<&[u8]>) -> Result<SecStep, GssError>;

    /// `get_mic` over `data` on an established context.
    fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, GssError>;
}

/// A platform's way of opening client contexts.
pub trait GssPlatform: Send + Sync {
    /// Short name for the status bar, e.g. `Kerberos (SSPI)`.
    fn label(&self) -> String;

    /// Acquires the current user's credential handle from the OS cache and prepares a client
    /// context towards `request`. Errors mean "not available" (no ticket, library missing).
    fn open(&self, request: &ContextRequest) -> Result<Box<dyn SecContext>, GssError>;
}

/// The platform backend for this OS: SSPI on Windows.
#[cfg(windows)]
pub type SystemPlatform = sspi::SspiPlatform;
/// The platform backend for this OS: the dlopen'ed system GSSAPI on Unix.
#[cfg(all(unix, not(target_vendor = "apple")))]
pub type SystemPlatform = system_gss::SystemGssPlatform;
/// No Kerberos support on this OS: every attempt is "not applicable".
#[cfg(not(any(windows, all(unix, not(target_vendor = "apple")))))]
pub type SystemPlatform = UnsupportedPlatform;

/// Placeholder for operating systems without a backend.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedPlatform;

impl GssPlatform for UnsupportedPlatform {
    fn label(&self) -> String {
        "Kerberos (unsupported)".into()
    }

    fn open(&self, _request: &ContextRequest) -> Result<Box<dyn SecContext>, GssError> {
        Err(GssError::new("Kerberos is not supported on this platform"))
    }
}

/// `gssapi-with-mic` over the OS Kerberos stack. Register with
/// `AuthRegistry::register_gssapi(Arc::new(KerberosBackend::system(config)))`; the default
/// [`AuthOrder`](crate::auth::AuthOrder) already places it after publickey and before
/// keyboard-interactive/password.
pub struct KerberosBackend {
    platform: Arc<dyn GssPlatform>,
    config: KerberosConfig,
}

impl KerberosBackend {
    /// The backend for this OS.
    pub fn system(config: KerberosConfig) -> Self {
        Self::with_platform(Arc::new(SystemPlatform::default()), config)
    }

    /// A backend over `platform` (tests, or an application-supplied stack).
    pub fn with_platform(platform: Arc<dyn GssPlatform>, config: KerberosConfig) -> Self {
        Self { platform, config }
    }

    pub fn config(&self) -> &KerberosConfig {
        &self.config
    }
}

impl GssapiBackend for KerberosBackend {
    fn label(&self) -> String {
        self.platform.label()
    }

    fn mechanisms(&self) -> Vec<Vec<u8>> {
        vec![KERBEROS_V5_OID.to_vec()]
    }

    fn start<'a>(
        &'a self,
        target: &'a GssapiTarget,
    ) -> BoxFuture<'a, Result<Option<Box<dyn GssapiContext>>, AuthError>> {
        Box::pin(async move {
            let Some(request) = ContextRequest::new(&self.config, &target.host) else {
                tracing::debug!("gssapi skipped: the host has no usable service principal");
                return Ok(None);
            };
            let platform = Arc::clone(&self.platform);
            let opened = tokio::task::spawn_blocking(move || {
                let mut context = platform.open(&request)?;
                let first = context.step(None)?;
                Ok::<_, GssError>((context, first))
            })
            .await;
            match opened {
                Ok(Ok((context, first))) => Ok(Some(
                    Box::new(KerberosContext::new(context, first)) as Box<dyn GssapiContext>,
                )),
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "gssapi not applicable: no usable Kerberos credentials");
                    Ok(None)
                }
                Err(err) => {
                    tracing::warn!(error = %err, "gssapi context setup task failed");
                    Ok(None)
                }
            }
        })
    }
}

/// The russh-facing state machine over a [`SecContext`].
struct KerberosContext {
    inner: Option<Box<dyn SecContext>>,
    /// The output of the eager first `init_sec_context` from `start`, sent on the first step.
    pending: Option<SecStep>,
    finished: bool,
}

impl KerberosContext {
    fn new(inner: Box<dyn SecContext>, first: SecStep) -> Self {
        Self {
            inner: Some(inner),
            pending: Some(first),
            finished: false,
        }
    }

    /// Runs `work` on the blocking pool with the platform context, then puts it back.
    async fn blocking<R: Send + 'static>(
        &mut self,
        work: impl FnOnce(&mut dyn SecContext) -> Result<R, GssError> + Send + 'static,
    ) -> Result<R, AuthError> {
        let mut context = self
            .inner
            .take()
            .ok_or_else(|| AuthError::Gssapi("the security context is gone".into()))?;
        let (context, result) = tokio::task::spawn_blocking(move || {
            let result = work(&mut *context);
            (context, result)
        })
        .await
        .map_err(|err| AuthError::Gssapi(format!("gssapi task failed: {err}")))?;
        self.inner = Some(context);
        result.map_err(|err| AuthError::Gssapi(err.0))
    }

    async fn advance(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> Result<GssapiStep, AuthError> {
        if self.finished {
            return Err(AuthError::Gssapi("the exchange is already complete".into()));
        }
        if let Some(mechanism) = selected_mechanism
            && mechanism != KERBEROS_V5_OID
        {
            return Err(AuthError::Gssapi(
                "the server selected a mechanism that was not offered".into(),
            ));
        }
        let step = match (input_token, self.pending.take()) {
            (None, Some(first)) => first,
            (Some(token), _) => {
                self.blocking(move |context| context.step(Some(&token)))
                    .await?
            }
            (None, None) => {
                return Err(AuthError::Gssapi("the server sent no token".into()));
            }
        };
        if !step.established {
            let token = step
                .token
                .ok_or_else(|| AuthError::Gssapi("the mechanism produced no token".into()))?;
            return Ok(GssapiStep::Continue { token });
        }
        let mic = self.blocking(move |context| context.mic(&mic_data)).await?;
        self.finished = true;
        Ok(GssapiStep::Complete {
            token: step.token,
            mic: Some(mic),
        })
    }
}

impl GssapiContext for KerberosContext {
    fn step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> BoxFuture<'_, Result<GssapiStep, AuthError>> {
        Box::pin(self.advance(selected_mechanism, input_token, mic_data))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::auth::{AuthMethodKind, AuthOrder, AuthRegistry};

    type Inputs = Arc<Mutex<Vec<Option<Vec<u8>>>>>;

    /// Records what the backend asked of the platform and replays scripted steps.
    #[derive(Default)]
    struct MockPlatform {
        requests: Mutex<Vec<ContextRequest>>,
        open_error: Option<GssError>,
        steps: Mutex<Vec<Result<SecStep, GssError>>>,
        seen_inputs: Inputs,
        mic_error: bool,
    }

    struct MockContext {
        steps: Vec<Result<SecStep, GssError>>,
        seen_inputs: Inputs,
        mic_error: bool,
    }

    impl SecContext for MockContext {
        fn step(&mut self, input: Option<&[u8]>) -> Result<SecStep, GssError> {
            self.seen_inputs
                .lock()
                .unwrap()
                .push(input.map(<[u8]>::to_vec));
            self.steps.remove(0)
        }

        fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, GssError> {
            if self.mic_error {
                return Err(GssError::new("mic failed"));
            }
            let mut mic = b"mic:".to_vec();
            mic.extend_from_slice(data);
            Ok(mic)
        }
    }

    impl GssPlatform for MockPlatform {
        fn label(&self) -> String {
            "Kerberos (mock)".into()
        }

        fn open(&self, request: &ContextRequest) -> Result<Box<dyn SecContext>, GssError> {
            self.requests.lock().unwrap().push(request.clone());
            if let Some(err) = &self.open_error {
                return Err(err.clone());
            }
            Ok(Box::new(MockContext {
                steps: std::mem::take(&mut *self.steps.lock().unwrap()),
                seen_inputs: Arc::clone(&self.seen_inputs),
                mic_error: self.mic_error,
            }))
        }
    }

    fn scripted(steps: Vec<Result<SecStep, GssError>>) -> MockPlatform {
        MockPlatform {
            steps: Mutex::new(steps),
            ..MockPlatform::default()
        }
    }

    fn step(token: Option<&[u8]>, established: bool) -> Result<SecStep, GssError> {
        Ok(SecStep {
            token: token.map(<[u8]>::to_vec),
            established,
        })
    }

    fn target(host: &str) -> GssapiTarget {
        GssapiTarget {
            host: host.into(),
            username: "alice".into(),
        }
    }

    fn make_backend(
        platform: MockPlatform,
        config: KerberosConfig,
    ) -> (Arc<MockPlatform>, KerberosBackend) {
        let platform = Arc::new(platform);
        let backend = KerberosBackend::with_platform(platform.clone(), config);
        (platform, backend)
    }

    async fn started(backend: &KerberosBackend, host: &str) -> Box<dyn GssapiContext> {
        backend.start(&target(host)).await.unwrap().unwrap()
    }

    #[test]
    fn offers_only_the_kerberos_5_mechanism() {
        let (_, backend) = make_backend(MockPlatform::default(), KerberosConfig::default());
        assert_eq!(backend.mechanisms(), vec![KERBEROS_V5_OID.to_vec()]);
        assert_eq!(backend.label(), "Kerberos (mock)");
    }

    #[test]
    fn spn_is_host_slash_lowercase_fqdn_without_trailing_dot() {
        let request =
            ContextRequest::new(&KerberosConfig::default(), "Server.Example.COM.").unwrap();
        assert_eq!(request.spn(), "host/server.example.com");
        assert_eq!(request.hostbased_name(), "host@server.example.com");
        let custom = KerberosConfig {
            service_class: "sshd".into(),
            ..KerberosConfig::default()
        };
        assert_eq!(
            ContextRequest::new(&custom, "srv").unwrap().spn(),
            "sshd/srv"
        );
    }

    #[test]
    fn hosts_without_a_usable_spn_are_rejected() {
        let config = KerberosConfig::default();
        for host in ["", " ", "10.0.0.1", "::1", "[fe80::1]", "2001:db8::1"] {
            assert_eq!(ContextRequest::new(&config, host), None, "{host:?}");
        }
    }

    #[test]
    fn delegation_is_off_by_default_and_only_set_by_config() {
        assert!(!KerberosConfig::default().delegate_credentials);
        let request = ContextRequest::new(&KerberosConfig::default(), "srv.example.com").unwrap();
        assert!(!request.delegate);
        let opted_in = KerberosConfig {
            delegate_credentials: true,
            ..KerberosConfig::default()
        };
        assert!(
            ContextRequest::new(&opted_in, "srv.example.com")
                .unwrap()
                .delegate
        );
    }

    #[tokio::test]
    async fn default_backend_never_requests_delegation_from_the_platform() {
        let (platform, backend) = make_backend(
            scripted(vec![step(Some(b"ap-req"), false)]),
            KerberosConfig::default(),
        );
        started(&backend, "srv.example.com").await;
        let requests = platform.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].delegate);
        assert_eq!(requests[0].spn(), "host/srv.example.com");
    }

    #[tokio::test]
    async fn opted_in_delegation_reaches_the_platform() {
        let config = KerberosConfig {
            delegate_credentials: true,
            ..KerberosConfig::default()
        };
        let (platform, backend) =
            make_backend(scripted(vec![step(Some(b"ap-req"), false)]), config);
        started(&backend, "srv.example.com").await;
        assert!(platform.requests.lock().unwrap()[0].delegate);
    }

    #[tokio::test]
    async fn no_ticket_or_kdc_makes_the_method_not_applicable_not_an_error() {
        let platform = MockPlatform {
            open_error: Some(GssError::new("no credentials cache found")),
            ..MockPlatform::default()
        };
        let (_, backend) = make_backend(platform, KerberosConfig::default());
        assert!(
            backend
                .start(&target("srv.example.com"))
                .await
                .unwrap()
                .is_none()
        );

        // The TGT exists but the KDC cannot be reached / does not know the service: the
        // failure is in the first init_sec_context, still before any SSH message.
        let (_, backend) = backend_with_steps(vec![Err(GssError::new("cannot contact any KDC"))]);
        assert!(
            backend
                .start(&target("srv.example.com"))
                .await
                .unwrap()
                .is_none()
        );
    }

    fn backend_with_steps(
        steps: Vec<Result<SecStep, GssError>>,
    ) -> (Arc<MockPlatform>, KerberosBackend) {
        make_backend(scripted(steps), KerberosConfig::default())
    }

    #[tokio::test]
    async fn ip_literal_hosts_are_not_applicable_and_never_reach_the_platform() {
        let (platform, backend) = make_backend(MockPlatform::default(), KerberosConfig::default());
        assert!(backend.start(&target("192.0.2.7")).await.unwrap().is_none());
        assert!(platform.requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn mutual_exchange_continues_then_completes_with_mic_over_the_supplied_data() {
        let (platform, backend) =
            backend_with_steps(vec![step(Some(b"ap-req"), false), step(None, true)]);
        let mut context = started(&backend, "srv.example.com").await;

        let first = context
            .step(Some(KERBEROS_V5_OID.to_vec()), None, b"data".to_vec())
            .await
            .unwrap();
        assert_eq!(
            first,
            GssapiStep::Continue {
                token: b"ap-req".to_vec()
            }
        );

        let last = context
            .step(None, Some(b"ap-rep".to_vec()), b"data".to_vec())
            .await
            .unwrap();
        assert_eq!(
            last,
            GssapiStep::Complete {
                token: None,
                mic: Some(b"mic:data".to_vec())
            }
        );
        // The eager first call carried no server token; the next passed the server's through.
        assert_eq!(
            *platform.seen_inputs.lock().unwrap(),
            vec![None, Some(b"ap-rep".to_vec())]
        );
        // The exchange is over: another step is an error, not a second MIC.
        assert!(matches!(
            context.step(None, Some(b"x".to_vec()), b"d".to_vec()).await,
            Err(AuthError::Gssapi(_))
        ));
    }

    #[tokio::test]
    async fn established_on_the_first_step_sends_the_final_token_with_the_mic() {
        let (_, backend) = backend_with_steps(vec![step(Some(b"ap-req"), true)]);
        let mut context = started(&backend, "srv.example.com").await;
        let done = context
            .step(Some(KERBEROS_V5_OID.to_vec()), None, b"abc".to_vec())
            .await
            .unwrap();
        assert_eq!(
            done,
            GssapiStep::Complete {
                token: Some(b"ap-req".to_vec()),
                mic: Some(b"mic:abc".to_vec())
            }
        );
    }

    #[tokio::test]
    async fn unoffered_mechanism_selection_is_rejected() {
        let (_, backend) = backend_with_steps(vec![step(Some(b"ap-req"), false)]);
        let mut context = started(&backend, "srv.example.com").await;
        // 1.3.6.1.5.5.2 (SPNEGO), never offered.
        let other = vec![0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        let err = context
            .step(Some(other), None, Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Gssapi(message) if message.contains("not offered")));
    }

    #[tokio::test]
    async fn mid_exchange_and_mic_failures_are_gssapi_errors() {
        let (_, backend) = backend_with_steps(vec![
            step(Some(b"ap-req"), false),
            Err(GssError::new("bad token")),
        ]);
        let mut context = started(&backend, "srv.example.com").await;
        context
            .step(Some(KERBEROS_V5_OID.to_vec()), None, Vec::new())
            .await
            .unwrap();
        let err = context
            .step(None, Some(b"junk".to_vec()), Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Gssapi(message) if message == "bad token"));

        let platform = MockPlatform {
            mic_error: true,
            ..scripted(vec![step(None, true)])
        };
        let (_, backend) = make_backend(platform, KerberosConfig::default());
        let mut context = started(&backend, "srv.example.com").await;
        let err = context
            .step(Some(KERBEROS_V5_OID.to_vec()), None, Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Gssapi(message) if message == "mic failed"));
    }

    #[tokio::test]
    async fn incomplete_context_without_a_token_is_an_error() {
        let (_, backend) = backend_with_steps(vec![step(None, false)]);
        let mut context = started(&backend, "srv.example.com").await;
        assert!(
            context
                .step(Some(KERBEROS_V5_OID.to_vec()), None, Vec::new())
                .await
                .is_err()
        );
    }

    #[test]
    fn registers_with_the_auth_registry_between_publickey_and_keyboard_interactive() {
        let (_, backend) = make_backend(MockPlatform::default(), KerberosConfig::default());
        let mut registry = AuthRegistry::standard(AuthOrder::default());
        registry.register_gssapi(Arc::new(backend));
        let plan: Vec<_> = registry.plan().iter().map(|method| method.kind()).collect();
        assert_eq!(
            plan,
            vec![
                AuthMethodKind::None,
                AuthMethodKind::GssapiWithMic,
                AuthMethodKind::KeyboardInteractive
            ]
        );
    }

    /// Without a Kerberos ticket (CI, dev machines outside a realm) the system backend must
    /// be "not applicable" rather than an error. Skipped when a real ticket cache is opted in.
    #[tokio::test]
    async fn system_backend_without_a_ticket_is_not_applicable() {
        if std::env::var_os("TRANSITUS_KRB5_E2E").is_some() {
            return;
        }
        let backend = KerberosBackend::system(KerberosConfig::default());
        let started = backend
            .start(&target("no-such-host.invalid"))
            .await
            .unwrap();
        assert!(started.is_none());
    }
}
