//! The update check: ask the release server for the latest stable release, compare it with the
//! running version and, when it is newer, fetch the release manifest.
//!
//! Nothing here is a trust decision. The manifest comes back inside
//! [`UpdateCheckResult::Available`] flagged only by its type as unverified; checking its minisign
//! signature, and every install action, belong to the install step. The only request data is a
//! plain `User-Agent` of product and version - no identifiers, no telemetry.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use semver::{BuildMetadata, Version};
use serde::Deserialize;
use transitus_core::settings::{
    EffectiveSettings, LockedFields, MAX_UPDATE_CHECK_INTERVAL_HOURS,
    MIN_UPDATE_CHECK_INTERVAL_HOURS,
};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use url::Url;

use crate::manifest::{
    MANIFEST_ASSET_NAME, MAX_MANIFEST_BYTES, Manifest, ManifestError, SIGNATURE_ASSET_NAME,
};
use crate::proxy::{ProxyError, ProxyPlan};

/// The release permalink of the official project (GitLab resolves `latest` to the newest release).
const OFFICIAL_LATEST_RELEASE_URL: &str =
    "https://gitlab.wobig.tech/api/v4/projects/applications%2Ftransitus/releases/permalink/latest";
const MAX_RELEASE_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_REDIRECTS: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Whole-transfer limit for a release asset (packages run to a few hundred MB).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// What the app shell needs to know about update checking, taken from the effective settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSettings {
    /// `false` when the admin policy turned update checks off: no request is ever made.
    pub enabled: bool,
    /// Time between background checks.
    pub interval: Duration,
    pub proxy: ProxyPlan,
}

impl UpdateSettings {
    pub fn from_effective(effective: &EffectiveSettings, locked: &LockedFields) -> Self {
        let hours = effective.update_check_interval_hours.clamp(
            MIN_UPDATE_CHECK_INTERVAL_HOURS,
            MAX_UPDATE_CHECK_INTERVAL_HOURS,
        );
        Self {
            enabled: effective.updates_enabled,
            interval: Duration::from_secs(u64::from(hours) * 3600),
            proxy: ProxyPlan::from_settings(&effective.proxy, locked.proxy),
        }
    }
}

/// Where to look for releases. Production code can only reach [`ReleaseSource::official`]; the
/// plain-http constructor exists for this crate's tests alone, so no setting can downgrade it.
#[derive(Clone, Debug)]
pub struct ReleaseSource {
    latest_release_url: Url,
    allow_http: bool,
}

impl ReleaseSource {
    pub fn official() -> Self {
        Self {
            latest_release_url: Url::parse(OFFICIAL_LATEST_RELEASE_URL)
                .expect("the official release URL is valid"),
            allow_http: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn insecure_for_tests(latest_release_url: &str) -> Self {
        Self {
            latest_release_url: Url::parse(latest_release_url).expect("test URL"),
            allow_http: true,
        }
    }

    pub fn latest_release_url(&self) -> &Url {
        &self.latest_release_url
    }

    /// An asset link from the release JSON is only followed when it is https (or http for test
    /// sources) and on the same origin as the release API.
    fn accept_asset_url(&self, link: &str) -> Option<Url> {
        let url = Url::parse(link).ok()?;
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        (scheme_ok && url.origin() == self.latest_release_url.origin()).then_some(url)
    }
}

/// How hard to retry when the server pushes back (429, 502, 503, 504).
///
/// Unauthenticated rate limits of the self-hosted GitLab instance are unverified, so this honors
/// `Retry-After` (seconds) when present, otherwise backs off exponentially, and gives up
/// instead of waiting longer than `max_delay`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total requests per URL, first try included.
    pub max_attempts: u32,
    /// Delay before the first retry; doubles on each further one.
    pub base_delay: Duration,
    /// Longest single wait; a `Retry-After` beyond it ends the check as rate limited.
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
        }
    }
}

/// A release newer than the running build, with its manifest. The manifest is UNVERIFIED: it is
/// only for showing candidate release info and must not drive any download or install until its
/// signature has been checked against the pinned release key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: Version,
    pub tag: String,
    pub manifest: Manifest,
    /// The exact bytes the signature covers.
    pub manifest_bytes: Vec<u8>,
    pub manifest_url: Url,
    /// Where the minisign signature of `manifest_bytes` lives.
    pub signature_url: Url,
    /// Every release asset link that passed the same-origin https check, by asset name. Links
    /// failing it are dropped, so an asset missing here cannot be downloaded.
    pub asset_urls: BTreeMap<String, Url>,
}

impl AvailableUpdate {
    /// The download link of the release asset called `name`, if the release offers one.
    pub fn asset_url(&self, name: &str) -> Option<&Url> {
        self.asset_urls.get(name)
    }
}

/// Outcome of one update check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheckResult {
    /// The newest stable release is not newer than the running build.
    UpToDate {
        latest: Version,
    },
    /// A newer stable release exists; its manifest is unverified.
    Available(Box<AvailableUpdate>),
    /// The project has not published a release yet. Not an error.
    NoRelease,
    /// An admin policy turned update checks off; nothing was requested.
    Disabled,
    Error(UpdateCheckError),
}

/// Why a check failed. Messages carry no response content beyond short field names.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpdateCheckError {
    #[error(transparent)]
    Proxy(#[from] ProxyError),
    #[error("could not reach the update server: {0}")]
    Network(String),
    #[error("the update server answered with HTTP status {0}")]
    HttpStatus(u16),
    #[error("the update server is rate limiting requests (retry after {retry_after:?})")]
    RateLimited { retry_after: Option<Duration> },
    #[error("the update server's response was larger than allowed")]
    ResponseTooLarge,
    #[error("could not store the download: {0}")]
    Storage(String),
    #[error("the release data is not valid: {0}")]
    InvalidRelease(String),
    #[error("the release tag `{0}` is not a version")]
    InvalidTag(String),
    #[error("the release has no `{0}` asset")]
    MissingAsset(&'static str),
    #[error("the `{0}` asset link is not an https link on the update server")]
    UntrustedAssetUrl(&'static str),
    #[error(transparent)]
    InvalidManifest(#[from] ManifestError),
    #[error("the manifest is for {manifest} but the release is {release}")]
    ManifestVersionMismatch { release: Version, manifest: Version },
}

/// `true` when `candidate` is a stable release newer than `current`. Pre-release candidates are
/// never newer on the stable channel, whatever their precedence, and build metadata is ignored as
/// SemVer requires.
pub fn is_newer_stable(current: &Version, candidate: &Version) -> bool {
    let without_build = |version: &Version| Version {
        build: BuildMetadata::EMPTY,
        ..version.clone()
    };
    candidate.pre.is_empty() && without_build(candidate) > without_build(current)
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    upcoming_release: bool,
    #[serde(default)]
    assets: ReleaseAssets,
}

#[derive(Default, Deserialize)]
struct ReleaseAssets {
    #[serde(default)]
    links: Vec<AssetLink>,
}

#[derive(Deserialize)]
struct AssetLink {
    name: String,
    url: String,
}

struct Response {
    status: u16,
    body: Vec<u8>,
}

/// Checks the release server for updates.
pub struct UpdateChecker {
    current: Version,
    settings: UpdateSettings,
    source: ReleaseSource,
    retry: RetryPolicy,
}

impl UpdateChecker {
    /// `current` is the running build's version.
    pub fn new(current: Version, settings: UpdateSettings) -> Self {
        Self {
            current,
            settings,
            source: ReleaseSource::official(),
            retry: RetryPolicy::default(),
        }
    }

    pub fn with_retry_policy(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_source(mut self, source: ReleaseSource) -> Self {
        self.source = source;
        self
    }

    pub fn settings(&self) -> &UpdateSettings {
        &self.settings
    }

    /// The running build's version every candidate is compared with.
    pub fn current_version(&self) -> &Version {
        &self.current
    }

    /// Runs one check now, blocking while it talks to the server. Make no request when the admin
    /// policy disabled updates.
    pub fn check_now(&self) -> UpdateCheckResult {
        if !self.settings.enabled {
            return UpdateCheckResult::Disabled;
        }
        match self.check() {
            Ok(result) => result,
            Err(err) => {
                tracing::warn!(error = %err, "update check failed");
                UpdateCheckResult::Error(err)
            }
        }
    }

    fn check(&self) -> Result<UpdateCheckResult, UpdateCheckError> {
        let agent = self.build_agent(REQUEST_TIMEOUT)?;

        let response = self.get(
            &agent,
            self.source.latest_release_url().as_str(),
            MAX_RELEASE_JSON_BYTES,
        )?;
        match response.status {
            200 => {}
            404 => return Ok(UpdateCheckResult::NoRelease),
            status => return Err(UpdateCheckError::HttpStatus(status)),
        }
        let release: Release = serde_json::from_slice(&response.body)
            .map_err(|err| UpdateCheckError::InvalidRelease(err.to_string()))?;
        if release.upcoming_release {
            return Ok(UpdateCheckResult::NoRelease);
        }

        let tag = release.tag_name;
        let version = Version::parse(tag.strip_prefix('v').unwrap_or(&tag))
            .map_err(|_| UpdateCheckError::InvalidTag(tag.chars().take(64).collect()))?;
        if !is_newer_stable(&self.current, &version) {
            return Ok(UpdateCheckResult::UpToDate { latest: version });
        }

        let manifest_url = self.asset_url(&release.assets, MANIFEST_ASSET_NAME)?;
        let signature_url = self.asset_url(&release.assets, SIGNATURE_ASSET_NAME)?;

        let response = self.get(&agent, manifest_url.as_str(), MAX_MANIFEST_BYTES)?;
        if response.status != 200 {
            return Err(UpdateCheckError::HttpStatus(response.status));
        }
        let manifest = Manifest::parse(&response.body)?;
        if manifest.version != version {
            return Err(UpdateCheckError::ManifestVersionMismatch {
                release: version,
                manifest: manifest.version,
            });
        }

        let asset_urls = release
            .assets
            .links
            .iter()
            .filter_map(|link| {
                let url = self.source.accept_asset_url(&link.url)?;
                Some((link.name.clone(), url))
            })
            .collect();

        Ok(UpdateCheckResult::Available(Box::new(AvailableUpdate {
            version,
            tag,
            manifest,
            manifest_bytes: response.body,
            manifest_url,
            signature_url,
            asset_urls,
        })))
    }

    fn asset_url(
        &self,
        assets: &ReleaseAssets,
        name: &'static str,
    ) -> Result<Url, UpdateCheckError> {
        let link = assets
            .links
            .iter()
            .find(|link| link.name == name)
            .ok_or(UpdateCheckError::MissingAsset(name))?;
        self.source
            .accept_asset_url(&link.url)
            .ok_or(UpdateCheckError::UntrustedAssetUrl(name))
    }

    /// Fetches a small release file (the signature) on the check agent, refusing more than
    /// `max_bytes`. Anything but 200 is an error.
    pub(crate) fn fetch_small(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<Vec<u8>, UpdateCheckError> {
        let agent = self.build_agent(REQUEST_TIMEOUT)?;
        let response = self.get(&agent, url.as_str(), max_bytes)?;
        match response.status {
            200 => Ok(response.body),
            status => Err(UpdateCheckError::HttpStatus(status)),
        }
    }

    /// Streams a release asset into `sink` with the same TLS, proxy and retry handling as the
    /// check, but a download-sized timeout. Fails with [`UpdateCheckError::ResponseTooLarge`] as
    /// soon as more than `max_bytes` arrive; returns the byte count written.
    pub(crate) fn download_to(
        &self,
        url: &Url,
        max_bytes: u64,
        sink: &mut dyn Write,
    ) -> Result<u64, UpdateCheckError> {
        let agent = self.build_agent(DOWNLOAD_TIMEOUT)?;
        let response = self.send(&agent, url.as_str())?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(UpdateCheckError::HttpStatus(status));
        }
        // One byte over the limit is read so an oversized body is detected, not truncated.
        let mut reader = response
            .into_body()
            .into_reader()
            .take(max_bytes.saturating_add(1));
        let mut buffer = vec![0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let read = match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(UpdateCheckError::Network(err.to_string())),
            };
            written += read as u64;
            if written > max_bytes {
                return Err(UpdateCheckError::ResponseTooLarge);
            }
            sink.write_all(&buffer[..read])
                .map_err(|err| UpdateCheckError::Storage(err.to_string()))?;
        }
        Ok(written)
    }

    fn build_agent(&self, timeout: Duration) -> Result<ureq::Agent, UpdateCheckError> {
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .build();
        let builder = ureq::Agent::config_builder()
            .https_only(!self.source.allow_http)
            .http_status_as_error(false)
            .max_redirects(MAX_REDIRECTS)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(timeout))
            .user_agent(format!("Transitus/{}", self.current))
            .tls_config(tls);
        let builder = match self.settings.proxy.explicit_proxy()? {
            Some(proxy) => builder.proxy(Some(proxy)),
            // Only test sources are plain http; they must not depend on the machine's proxy.
            None if self.source.allow_http => builder.proxy(None),
            None => builder,
        };
        Ok(builder.build().new_agent())
    }

    /// GET with bounded retry on server pushback, reading at most `max_body` bytes.
    fn get(
        &self,
        agent: &ureq::Agent,
        url: &str,
        max_body: usize,
    ) -> Result<Response, UpdateCheckError> {
        let response = self.send(agent, url)?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .with_config()
            .limit(max_body as u64)
            .read_to_vec()
            .map_err(|err| match err {
                ureq::Error::BodyExceedsLimit(_) => UpdateCheckError::ResponseTooLarge,
                other => UpdateCheckError::Network(other.to_string()),
            })?;
        Ok(Response { status, body })
    }

    /// Sends a GET, retrying on server pushback, and returns the first other response.
    /// Transport failures are not retried: they mean the server is unreachable, and the next
    /// scheduled check tries again.
    fn send(
        &self,
        agent: &ureq::Agent,
        url: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, UpdateCheckError> {
        let max_attempts = self.retry.max_attempts.max(1);
        let mut attempt = 1;
        loop {
            let response = agent
                .get(url)
                .call()
                .map_err(|err| UpdateCheckError::Network(err.to_string()))?;
            let status = response.status().as_u16();

            if matches!(status, 429 | 502 | 503 | 504) {
                let retry_after = retry_after(&response);
                let delay = retry_after.unwrap_or_else(|| {
                    self.retry
                        .base_delay
                        .saturating_mul(1 << (attempt - 1).min(16))
                });
                let giving_up = attempt >= max_attempts || delay > self.retry.max_delay;
                if giving_up {
                    return Err(match status {
                        429 | 503 => UpdateCheckError::RateLimited { retry_after },
                        other => UpdateCheckError::HttpStatus(other),
                    });
                }
                tracing::debug!(
                    status,
                    ?delay,
                    attempt,
                    "update server pushed back, retrying"
                );
                std::thread::sleep(delay);
                attempt += 1;
                continue;
            }
            return Ok(response);
        }
    }
}

impl fmt::Debug for UpdateChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateChecker")
            .field("current", &self.current)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// `Retry-After` in its delay-seconds form; the HTTP-date form is ignored (backoff applies).
fn retry_after(response: &ureq::http::Response<ureq::Body>) -> Option<Duration> {
    let seconds = response
        .headers()
        .get("retry-after")?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests;
