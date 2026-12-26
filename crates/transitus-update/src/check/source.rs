//! Where releases are looked up and which links inside a release are followed.
//!
//! The official source is GitHub first, then the GitLab project as a fallback. Each source has
//! its own JSON shape and its own rule for the links in it: GitHub assets must sit on the
//! project's download path ([`GitHubReleases`], the one list of hosts and paths), GitLab links
//! must share the release API's origin.

use url::Url;

/// The official GitHub project: its release API, the hosts a release download may touch and the
/// path its asset links live under.
pub struct GitHubReleases;

impl GitHubReleases {
    pub const LATEST_URL: &'static str =
        "https://api.github.com/repos/rwobig93/Transitus/releases/latest";
    pub const API_HOST: &'static str = "api.github.com";
    /// The host an asset link (`browser_download_url`) and the release page are on.
    pub const ASSET_HOST: &'static str = "github.com";
    pub const ASSET_PATH_PREFIX: &'static str = "/rwobig93/Transitus/releases/download/";
    pub const RELEASE_PAGE_PATH_PREFIX: &'static str = "/rwobig93/Transitus/releases/";
    /// The hosts a download may be redirected between: the asset link's own host and the two
    /// storage hosts GitHub serves release files from.
    pub const REDIRECT_HOSTS: [&'static str; 3] = [
        Self::ASSET_HOST,
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];
    pub const ACCEPT: &'static str = "application/vnd.github+json";
    pub const API_VERSION: &'static str = "2022-11-28";

    /// `true` for any host of the GitHub release flow, so a request starting there is held to
    /// [`Self::accepts_redirect`].
    pub fn owns(url: &Url) -> bool {
        url.host_str()
            .is_some_and(|host| host == Self::API_HOST || Self::REDIRECT_HOSTS.contains(&host))
    }

    /// An https link without credentials or port on `host`, with a path under `prefix`.
    fn accepts(url: &Url, host: &str, prefix: &str) -> bool {
        url.scheme() == "https"
            && url.host_str() == Some(host)
            && Self::is_plain(url)
            && url.path().starts_with(prefix)
    }

    fn is_plain(url: &Url) -> bool {
        url.port().is_none() && url.username().is_empty() && url.password().is_none()
    }

    pub fn accepts_asset(url: &Url) -> bool {
        Self::accepts(url, Self::ASSET_HOST, Self::ASSET_PATH_PREFIX)
    }

    pub fn accepts_release_page(url: &Url) -> bool {
        Self::accepts(url, Self::ASSET_HOST, Self::RELEASE_PAGE_PATH_PREFIX)
    }

    /// A redirect out of the GitHub release flow: https, no credentials or port, and one of
    /// [`Self::REDIRECT_HOSTS`] (the API host may only move within itself, as a renamed
    /// repository does).
    pub fn accepts_redirect(from: &Url, to: &Url) -> bool {
        let Some(host) = to.host_str() else {
            return false;
        };
        let allowed = Self::REDIRECT_HOSTS.contains(&host)
            || (host == Self::API_HOST && from.host_str() == Some(Self::API_HOST));
        to.scheme() == "https" && Self::is_plain(to) && allowed
    }
}

/// How the release JSON of a source is laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseShape {
    GitHub,
    GitLab,
}

/// Which links of a release a source's endpoint follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkRule {
    /// The official GitHub project's hosts and paths ([`GitHubReleases`]).
    GitHubProject,
    /// https (http for test sources) on the origin of the release API.
    SameOrigin,
}

/// One place to ask for the latest release.
#[derive(Clone, Debug)]
pub(crate) struct ReleaseEndpoint {
    url: Url,
    shape: ReleaseShape,
    rule: LinkRule,
}

impl ReleaseEndpoint {
    #[expect(
        clippy::expect_used,
        reason = "the official URLs are pinned literals covered by the check tests"
    )]
    pub(super) fn official_github() -> Self {
        Self {
            url: Url::parse(GitHubReleases::LATEST_URL).expect("the official release URL is valid"),
            shape: ReleaseShape::GitHub,
            rule: LinkRule::GitHubProject,
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "the official URLs are pinned literals covered by the check tests"
    )]
    pub(super) fn official_gitlab() -> Self {
        Self {
            url: Url::parse(super::OFFICIAL_GITLAB_LATEST_RELEASE_URL)
                .expect("the official release URL is valid"),
            shape: ReleaseShape::GitLab,
            rule: LinkRule::SameOrigin,
        }
    }

    /// An endpoint of a test or e2e source: same-origin links, and the GitHub shape when the path
    /// is a GitHub API one (`/repos/...`), the GitLab shape otherwise.
    #[cfg(any(test, feature = "e2e-test-hooks"))]
    pub(super) fn same_origin(url: Url) -> Self {
        let shape = if url.path().starts_with("/repos/") {
            ReleaseShape::GitHub
        } else {
            ReleaseShape::GitLab
        };
        Self {
            url,
            shape,
            rule: LinkRule::SameOrigin,
        }
    }

    pub(crate) fn url(&self) -> &Url {
        &self.url
    }

    pub(crate) fn shape(&self) -> ReleaseShape {
        self.shape
    }

    /// An asset link of this endpoint's release, when it may be followed.
    pub(crate) fn accept_asset(&self, link: &str, allow_http: bool) -> Option<Url> {
        let url = Url::parse(link).ok()?;
        let accepted = match self.rule {
            LinkRule::GitHubProject => GitHubReleases::accepts_asset(&url),
            LinkRule::SameOrigin => self.same_origin_https(&url, allow_http),
        };
        accepted.then_some(url)
    }

    /// The release page of this endpoint's release, when it may be shown to the user.
    pub(crate) fn accept_release_page(&self, link: &str, allow_http: bool) -> Option<Url> {
        let url = Url::parse(link).ok()?;
        let accepted = match self.rule {
            LinkRule::GitHubProject => GitHubReleases::accepts_release_page(&url),
            LinkRule::SameOrigin => self.same_origin_https(&url, allow_http),
        };
        accepted.then_some(url)
    }

    fn same_origin_https(&self, url: &Url, allow_http: bool) -> bool {
        let scheme_ok = url.scheme() == "https" || (allow_http && url.scheme() == "http");
        scheme_ok && url.origin() == self.url.origin()
    }
}

/// Where to look for releases. Production code can only reach [`ReleaseSource::official`]; the
/// plain-http constructor exists for this crate's tests alone, so no setting can downgrade it.
/// An e2e hooks build (feature `e2e-test-hooks`) uses [`ReleaseSource::from_e2e_env`]
/// instead and never the official source.
///
/// The endpoints are tried in order: the next one is asked only when the previous one is rate
/// limiting, answers with an error status or is unreachable.
#[derive(Clone, Debug)]
pub struct ReleaseSource {
    endpoints: Vec<ReleaseEndpoint>,
    allow_http: bool,
    /// Connect without any proxy, whatever the settings say: only the loopback source of an e2e
    /// hooks build.
    direct: bool,
}

impl ReleaseSource {
    /// GitHub releases, then the GitLab releases as a fallback.
    pub fn official() -> Self {
        Self {
            endpoints: vec![
                ReleaseEndpoint::official_github(),
                ReleaseEndpoint::official_gitlab(),
            ],
            allow_http: false,
            direct: false,
        }
    }

    /// The source this build talks to: [`Self::official`], or in an e2e hooks build only the
    /// loopback server of [`Self::from_e2e_env`] (an unreachable loopback address when the
    /// variable is unusable - never the official server).
    #[cfg(not(feature = "e2e-test-hooks"))]
    pub(crate) fn for_build() -> Self {
        Self::official()
    }

    #[cfg(feature = "e2e-test-hooks")]
    #[expect(clippy::expect_used, reason = "UNCONFIGURED_URL is a pinned literal")]
    pub(crate) fn for_build() -> Self {
        Self::from_e2e_env().unwrap_or_else(|err| {
            tracing::warn!(error = %err, "e2e hooks build without a usable release URL: checks fail");
            Self::loopback(
                Url::parse(crate::e2e::UNCONFIGURED_URL)
                    .expect("the unconfigured e2e URL is valid"),
                None,
            )
        })
    }

    /// e2e hooks build only: the release server named by `TRANSITUS_E2E_UPDATE_URL` (and
    /// optionally the fallback server of `TRANSITUS_E2E_UPDATE_FALLBACK_URL`), accepted only as
    /// plain http to `127.0.0.1` or `[::1]` and always reached without a proxy. See
    /// [`crate::e2e`].
    #[cfg(feature = "e2e-test-hooks")]
    pub fn from_e2e_env() -> Result<Self, crate::e2e::E2eHookError> {
        Self::from_e2e(&crate::e2e::E2eEnv::from_process())
    }

    #[cfg(feature = "e2e-test-hooks")]
    pub(crate) fn from_e2e(env: &crate::e2e::E2eEnv) -> Result<Self, crate::e2e::E2eHookError> {
        Ok(Self::loopback(
            env.release_url()?,
            env.fallback_release_url()?,
        ))
    }

    /// Plain-http loopback endpoints: the first one, then `fallback` when given. Never proxied.
    #[cfg(any(test, feature = "e2e-test-hooks"))]
    pub(crate) fn loopback(latest: Url, fallback: Option<Url>) -> Self {
        Self {
            endpoints: std::iter::once(latest)
                .chain(fallback)
                .map(ReleaseEndpoint::same_origin)
                .collect(),
            allow_http: true,
            direct: true,
        }
    }

    #[cfg(test)]
    pub(crate) fn insecure_for_tests(latest_release_url: &str) -> Self {
        Self::insecure_for_tests_with_fallback(latest_release_url, None)
    }

    #[cfg(test)]
    pub(crate) fn insecure_for_tests_with_fallback(latest: &str, fallback: Option<&str>) -> Self {
        Self {
            direct: false,
            ..Self::loopback(
                Url::parse(latest).expect("test URL"),
                fallback.map(|url| Url::parse(url).expect("test URL")),
            )
        }
    }

    /// A source that refuses plain http, whatever its URL says.
    #[cfg(test)]
    pub(crate) fn https_only_for_tests(latest: &str) -> Self {
        Self {
            allow_http: false,
            ..Self::insecure_for_tests(latest)
        }
    }

    /// The URL of the first endpoint.
    #[expect(
        clippy::expect_used,
        reason = "every constructor puts at least one endpoint in the source"
    )]
    pub fn latest_release_url(&self) -> &Url {
        self.endpoints
            .first()
            .expect("a release source has an endpoint")
            .url()
    }

    pub(crate) fn endpoints(&self) -> &[ReleaseEndpoint] {
        &self.endpoints
    }

    pub(super) fn allow_http(&self) -> bool {
        self.allow_http
    }

    pub(super) fn direct(&self) -> bool {
        self.direct
    }

    /// `true` when some endpoint of this source would show `page` as its release page.
    pub fn accepts_release_page(&self, page: &Url) -> bool {
        self.endpoints.iter().any(|endpoint| {
            endpoint
                .accept_release_page(page.as_str(), self.allow_http)
                .is_some()
        })
    }

    /// Whether a response to `from` may be followed to `to`. A request that starts on a GitHub
    /// release host stays on the GitHub release hosts; any other source only needs a scheme it
    /// may use.
    pub(super) fn accept_redirect(&self, from: &Url, to: &Url) -> bool {
        let scheme_ok = to.scheme() == "https" || (self.allow_http && to.scheme() == "http");
        scheme_ok && (!GitHubReleases::owns(from) || GitHubReleases::accepts_redirect(from, to))
    }
}
